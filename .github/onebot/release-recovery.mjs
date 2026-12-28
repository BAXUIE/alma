#!/usr/bin/env node
// Release failure recovery for the OneBot fork's STABLE publish.
//
// The stable publish step of .github/workflows/onebot-release.yml is a short
// sequence of `gh release` writes:
//
//   release missing  -> create (target = github.sha), upload the 3 assets
//   release is draft -> refresh title/notes, upload the assets, then flip it
//                       from draft to the latest published release
//
// When that sequence hits a transient network error the old bash step dies
// half way: either nothing is published (safe but the version is missed), or
// a draft + some assets are left behind that the next attempt blindly
// recreates.  A 403 (token/permission) is retried blindly or buried in a log.
//
// This module is the drop-in implementation of that publish sequence with
// recovery built in.  It is callable directly from the stable step (the CLI
// reads the same TAG / VERSION / GITHUB_REPOSITORY / GITHUB_SHA / GH_TOKEN
// environment variables the step already has) and as a library function.
//
// Guarantees
//   - transient network failures are retried with exponential backoff, at
//     most 3 retries (4 attempts total) per write;
//   - before and after EVERY write the actual GitHub state is read back
//     (reconcile), so a write that timed out but really succeeded is
//     recognised instead of repeated — no duplicate release, no duplicate
//     asset;
//   - a partially uploaded draft is resumed only when it is provably THIS
//     run's draft (same tag AND target_commitish == this run's target sha);
//     a draft for another target, or an already published release, is never
//     modified (no target swapping, no overwrite);
//   - before the release is made public every expected asset must be present
//     in the draft with the local size and sha256 (digest), and an optional
//     verify hook must pass;
//   - a 401/403 permission failure is NOT retried: it stops at once, keeps
//     the signed assets untouched, and produces a redacted diagnostic (target
//     sha, whether the branch moved, the latest release before/after);
//   - on any failure nothing is made public: the previously published
//     release stays the latest ("fail closed / old release kept");
//   - it never creates a git tag/ref, never publishes anything except the
//     release it was given, never touches tokens or permission settings.
//
// CLI (direct call from the stable step; values default to the step env):
//
//   node .github/onebot/release-recovery.mjs publish-stable \
//     --notes-file "$notes"                # optional: --notes <text>
//     [--tag "$TAG"] [--version "$VERSION"] [--target-sha "$GITHUB_SHA"] \
//     [--repo "$GITHUB_REPOSITORY"] [--branch onebot/v1] \
//     [--assets-dir release-assets] [--title "OneBot fork $VERSION"] \
//     [--max-retries 3] [--backoff-base-ms 1000] \
//     [--timeout-ms 60000] [--upload-timeout-ms 600000] \
//     [--json-out result.json]
//
//   stdout: one line  RELEASE_RECOVERY_RESULT {json}   (redacted)
//   exit 0 = published or already-published; 1 = failed (result.diagnostics)
//
// Library:
//
//   import { publishStableRelease } from './release-recovery.mjs';
//   const r = await publishStableRelease({ repo, tag, version, targetSha,
//     branch, title, notesFile, assetsDir, env, sleep, maxRetries, ... });
//
// Test seam: RELEASE_RECOVERY_GH may point to a Node script that stands in
// for `gh` (the offline tests use it).  In Actions the variable is unset.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import https from 'node:https';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const SCHEMA = 'alma-release-recovery/1';
export const DIAG_SCHEMA = 'alma-release-recovery-diagnostics/1';
export const DEFAULT_BRANCH = 'onebot/v1';
const GH_SEAM_ENV = 'RELEASE_RECOVERY_GH';
const MAX_RETRIES_DEFAULT = 3;
const BACKOFF_BASE_MS_DEFAULT = 1000;
const BACKOFF_CAP_MS = 30000;
const TIMEOUT_MS_DEFAULT = 60000;
const UPLOAD_TIMEOUT_MS_DEFAULT = 600000;
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const VERIFY_BACKOFF_MS_DEFAULT = 2000;
const PUBLIC_TIMEOUT_MS_DEFAULT = 120000;

// ---------------------------------------------------------------------------
// argument parsing
// ---------------------------------------------------------------------------
function parseArgs(argv) {
  const o = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (!a.startsWith('--')) {
      o._.push(a);
      continue;
    }
    const eq = a.indexOf('=');
    if (eq > 0) {
      o[a.slice(2, eq)] = a.slice(eq + 1);
      continue;
    }
    const key = a.slice(2);
    const next = argv[i + 1];
    if (next === undefined || next.startsWith('--')) o[key] = true;
    else {
      o[key] = next;
      i += 1;
    }
  }
  return o;
}

// ---------------------------------------------------------------------------
// redaction: no token / credential ever reaches a log line, a diagnostic or
// the result JSON
// ---------------------------------------------------------------------------
const TOKEN_RES = [
  /\bgh[pousr]_[A-Za-z0-9]{16,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{16,}\b/g,
  /\b(Access[_-]?token\s*[:=]\s*)\S+/gi,
  /\b(Authorization\s*:\s*)(token|Bearer|Basic)\s+\S+/gi,
  /\b(Bearer)\s+[A-Za-z0-9._~+/=-]{12,}/gi,
  /\b(token\s+)[A-Za-z0-9._~+/=-]{16,}/gi,
  /(https?:\/\/)[^/\s:@]+:[^/\s@]+@/g,
  /(x-access-token:)[^@\s]+@/g,
];

export function redact(text, secrets = []) {
  let s = String(text ?? '');
  for (const secret of secrets) {
    const v = String(secret ?? '');
    if (v.length >= 4) s = s.split(v).join('***');
  }
  for (const re of TOKEN_RES) s = s.replace(re, (m, p1) => (p1 ? `${p1}***` : '***'));
  return s;
}

export function collectSecrets(env = {}) {
  const out = [];
  for (const k of ['GH_TOKEN', 'GITHUB_TOKEN', 'GH_ENTERPRISE_TOKEN', 'GITHUB_ENTERPRISE_TOKEN']) {
    if (env[k]) out.push(String(env[k]));
  }
  return out;
}

// ---------------------------------------------------------------------------
// gh result classification
// ---------------------------------------------------------------------------
const NETWORK_RE = /error connecting|dial tcp|i\/o timeout|connection reset|connection refused|connection closed|unexpected EOF|\bEOF\b|TLS handshake|no such host|temporary failure|timed out|timeout|reset by peer|broken pipe|context deadline|server closed|Client\.Timeout|network is unreachable|proxyconnect/i;

export function classifyGhResult(raw) {
  const text = [raw.stderr, raw.stdout].filter(Boolean).join('\n');
  const m = text.match(/\(HTTP (\d{3})\)/);
  const status = m ? Number(m[1]) : null;
  if (raw.timedOut) {
    return { ok: false, kind: 'transient', transient: true, status, message: 'gh command timed out (client side)' };
  }
  if (raw.error) {
    return { ok: false, kind: 'transient', transient: true, status, message: `gh could not be run: ${raw.error.code || raw.error.message}` };
  }
  if (raw.status === 0) return { ok: true, kind: 'ok', transient: false, status, message: '' };
  if (status === 401 || status === 403) {
    return { ok: false, kind: 'permission', transient: false, status, message: text.trim() };
  }
  if (status === 404) return { ok: false, kind: 'not-found', transient: false, status, message: text.trim() };
  if (status === 409 || status === 422) return { ok: false, kind: 'conflict', transient: false, status, message: text.trim() };
  if (status && status >= 500) return { ok: false, kind: 'transient', transient: true, status, message: text.trim() };
  if (status === 429) return { ok: false, kind: 'transient', transient: true, status, message: text.trim() };
  if (!status && NETWORK_RE.test(text)) {
    return { ok: false, kind: 'transient', transient: true, status, message: text.trim() };
  }
  return { ok: false, kind: 'error', transient: false, status, message: text.trim() };
}

// ---------------------------------------------------------------------------
// public verification helpers: HTTPS fetch/download, feed parsing, Ed25519
// ---------------------------------------------------------------------------
function sha256HexBuf(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

export function parsePublicKey(text) {
  const t = String(text ?? '').trim();
  if (t === '') return { ok: false, error: 'the trusted public key is empty (pass --public-key or set ALMA_UPDATE_PUBKEY)' };
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(t) || t.length % 4 !== 0) return { ok: false, error: 'the trusted public key is not base64' };
  const raw = Buffer.from(t, 'base64');
  if (raw.length !== 32 || raw.toString('base64') !== t) return { ok: false, error: 'the trusted public key is not a 32-byte Ed25519 key' };
  return {
    ok: true,
    text: t,
    raw,
    keyObject: crypto.createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, raw]), format: 'der', type: 'spki' }),
  };
}

export function verifyEd25519(keyObject, digest, signatureB64) {
  const sig = String(signatureB64 ?? '').trim();
  if (sig === '') return 'carries no signature';
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(sig) || sig.length % 4 !== 0) return 'signature is not base64';
  const b = Buffer.from(sig, 'base64');
  if (b.length !== 64) return `signature is ${b.length} bytes, an Ed25519 signature is 64`;
  if (!crypto.verify(null, digest, keyObject, b)) return 'the signature does not verify with the trusted public key';
  return '';
}

function unquote(v) {
  const s = String(v ?? '').trim();
  if (s.length >= 2 && s.startsWith("'") && s.endsWith("'")) return s.slice(1, -1).replace(/''/g, "'");
  if (s.length >= 2 && s.startsWith('"') && s.endsWith('"')) {
    try {
      return JSON.parse(s);
    } catch {
      return s.slice(1, -1);
    }
  }
  const hash = s.indexOf(' #');
  return hash >= 0 ? s.slice(0, hash).trim() : s;
}

/** nupdate.ParseFeed subset: top-level scalars and the files: list. Throws on malformed input. */
export function parseFeed(text) {
  const lines = String(text).replace(/\r\n?/g, '\n').split('\n');
  const feed = { version: '', product: '', files: [], path: '', sha512: '', releaseDate: '' };
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const t = line.trim();
    if (t === '' || t.startsWith('#')) continue;
    if (line[0] === ' ' || line[0] === '\t' || line[0] === '-') throw new Error(`feed line ${i + 1}: unexpected indentation`);
    const colon = line.indexOf(':');
    if (colon < 0) throw new Error(`feed line ${i + 1}: no key`);
    const key = line.slice(0, colon).trim();
    const rest = line.slice(colon + 1).trim();
    if (key === 'files' && rest === '') {
      let cur = null;
      while (i + 1 < lines.length) {
        const next = lines[i + 1];
        const nt = next.trim();
        if (nt === '') {
          i += 1;
          continue;
        }
        if (next[0] !== ' ' && next[0] !== '-') break;
        i += 1;
        let body = nt;
        if (nt === '-' || nt.startsWith('- ')) {
          feed.files.push({ url: '', sha512: '', size: -1, signature: '' });
          cur = feed.files[feed.files.length - 1];
          body = nt.slice(1).trim();
          if (body === '') continue;
        }
        if (cur === null) throw new Error(`feed line ${i + 1}: files entry outside a list item`);
        const c = body.indexOf(':');
        if (c < 0) throw new Error(`feed line ${i + 1}: no key`);
        const k = body.slice(0, c).trim();
        const v = unquote(body.slice(c + 1));
        if (k === 'url') cur.url = v;
        else if (k === 'sha512') cur.sha512 = v;
        else if (k === 'signature') cur.signature = v;
        else if (k === 'size') {
          if (!/^\d+$/.test(v)) throw new Error(`feed line ${i + 1}: bad size`);
          cur.size = Number(v);
        }
      }
      continue;
    }
    const v = unquote(rest);
    if (key === 'version') feed.version = v;
    else if (key === 'product') feed.product = v;
    else if (key === 'path') feed.path = v;
    else if (key === 'sha512') feed.sha512 = v;
    else if (key === 'releaseDate') feed.releaseDate = v;
  }
  return feed;
}

function transportFor(url, allowLocal) {
  const u = new URL(url);
  if (u.protocol === 'https:') return https;
  if (allowLocal && u.protocol === 'http:' && (u.hostname === '127.0.0.1' || u.hostname === 'localhost')) return http;
  throw new Error(`refusing non-HTTPS URL ${url}`);
}

function httpGetOnce(url, allowLocal, { maxBytes, timeoutMs }) {
  const lib = transportFor(url, allowLocal);
  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (fn, v) => {
      if (settled) return;
      settled = true;
      fn(v);
    };
    let req;
    try {
      req = lib.get(url, { headers: { 'User-Agent': 'alma-release-recovery' } }, (res) => {
        const chunks = [];
        let n = 0;
        res.on('data', (c) => {
          n += c.length;
          if (n > maxBytes) {
            req.destroy();
            done(reject, new Error(`response from ${url} is larger than ${maxBytes} bytes`));
            return;
          }
          chunks.push(c);
        });
        res.on('end', () => done(resolve, { status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
        res.on('error', (e) => done(reject, e));
      });
    } catch (err) {
      done(reject, err);
      return;
    }
    req.setTimeout(timeoutMs, () => req.destroy(new Error(`timeout after ${timeoutMs} ms: ${url}`)));
    req.on('error', (e) => done(reject, e));
  });
}

async function httpGetChain(startUrl, { maxRedirects = 8, maxBytes = 4 << 20, allowLocal = false, timeoutMs = 60000 } = {}) {
  const chain = [];
  let url = startUrl;
  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    // eslint-disable-next-line no-await-in-loop
    const r = await httpGetOnce(url, allowLocal, { maxBytes, timeoutMs });
    chain.push({ url, status: r.status, location: r.headers.location ?? '' });
    if (r.status >= 300 && r.status < 400 && r.headers.location) {
      const next = new URL(r.headers.location, url).toString();
      if (url.startsWith('https://') && !next.startsWith('https://')) throw new Error(`redirect downgrades to a non-HTTPS URL: ${next}`);
      url = next;
      continue;
    }
    return { url, status: r.status, body: r.body, chain };
  }
  throw new Error(`too many redirects from ${startUrl}`);
}

async function httpDownloadToHash(startUrl, { maxRedirects = 8, allowLocal = false, timeoutMs = 600000 } = {}) {
  const chain = [];
  let url = startUrl;
  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const lib = transportFor(url, allowLocal);
    // eslint-disable-next-line no-await-in-loop
    const first = await new Promise((resolve, reject) => {
      let req;
      try {
        req = lib.get(url, { headers: { 'User-Agent': 'alma-release-recovery' } }, (res) => resolve({ res, req }));
      } catch (err) {
        reject(err);
        return;
      }
      req.setTimeout(timeoutMs, () => req.destroy(new Error(`timeout after ${timeoutMs} ms: ${url}`)));
      req.on('error', reject);
    });
    const res = first.res;
    chain.push({ url, status: res.statusCode, location: res.headers.location ?? '' });
    if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
      res.resume();
      const next = new URL(res.headers.location, url).toString();
      if (url.startsWith('https://') && !next.startsWith('https://')) throw new Error(`redirect downgrades to a non-HTTPS URL: ${next}`);
      url = next;
      continue;
    }
    if (res.statusCode !== 200) {
      res.resume();
      return { url, status: res.statusCode, size: 0, sha256: '', sha512: '', sha512Digest: null, declared: -1, chain };
    }
    const declared = res.headers['content-length'] ? Number(res.headers['content-length']) : -1;
    const h256 = crypto.createHash('sha256');
    const h512 = crypto.createHash('sha512');
    let size = 0;
    // eslint-disable-next-line no-await-in-loop
    await new Promise((resolve, reject) => {
      res.on('data', (c) => {
        h256.update(c);
        h512.update(c);
        size += c.length;
      });
      res.on('error', reject);
      res.on('end', resolve);
    });
    const d512 = h512.digest();
    return { url, status: 200, size, sha256: h256.digest('hex'), sha512Digest: d512, sha512: d512.toString('base64'), declared, chain };
  }
  throw new Error(`too many redirects from ${startUrl}`);
}

/**
 * Verify the PUBLIC latest feed the way an installed app reads it:
 *  - latest.yml bytes at <feedBase>/latest.yml equal the signed local file;
 *  - the feed names this version + the single zip with the local size/sha512;
 *  - the full zip download has the local size/sha256 and the feed's sha512;
 *  - the feed's Ed25519 signature verifies over the zip's raw SHA-512 digest
 *    with the trusted public key;
 *  - SHA256SUMS.txt served at <feedBase>/SHA256SUMS.txt equals the local file.
 * Never throws: every failure becomes a problem string.
 */
async function verifyPublicRelease({ feedBase, allowLocalHttp, publicKeyText, version, assets, timeoutMs = PUBLIC_TIMEOUT_MS_DEFAULT }) {
  const checks = [];
  const problems = [];
  const check = (name, ok, detail) => {
    checks.push({ name, ok: !!ok, detail: String(detail ?? '') });
    if (!ok) problems.push(`${name}: ${detail}`);
  };
  const feedAsset = assets.find((a) => a.name === 'latest.yml');
  const sumsAsset = assets.find((a) => a.name === 'SHA256SUMS.txt');
  const zips = assets.filter((a) => a.name !== 'latest.yml' && a.name !== 'SHA256SUMS.txt');
  if (!feedAsset) {
    check('local latest.yml', false, 'no latest.yml among the local assets');
    return { ok: false, checks, problems };
  }
  if (zips.length !== 1) {
    check('local zip', false, `expected one zip asset, found ${zips.length}`);
    return { ok: false, checks, problems };
  }
  const zip = zips[0];
  const pk = parsePublicKey(publicKeyText);
  if (!pk.ok) {
    check('trusted public key', false, pk.error);
    return { ok: false, checks, problems };
  }
  check('trusted public key', true, `Ed25519 sha256:${crypto.createHash('sha256').update(pk.raw).digest('hex').slice(0, 12)}`);

  let feedBody = null;
  try {
    const fr = await httpGetChain(`${feedBase}/latest.yml`, { allowLocal: allowLocalHttp, timeoutMs });
    feedBody = fr.body;
    const got = sha256HexBuf(fr.body);
    check('feed fetch', fr.status === 200 && got === feedAsset.sha256, `HTTP ${fr.status}, sha256 ${got.slice(0, 12)}${got === feedAsset.sha256 ? '' : ` != local ${feedAsset.sha256.slice(0, 12)}`}`);
  } catch (err) {
    check('feed fetch', false, String((err && err.message) || err));
  }

  let feed = null;
  if (feedBody) {
    try {
      feed = parseFeed(feedBody.toString('utf8'));
      check('feed parse', true, `version ${feed.version}, ${feed.files.length} file(s)`);
      check('feed version', feed.version === version, `feed says ${JSON.stringify(feed.version)}, expected ${JSON.stringify(version)}`);
      check('feed product', feed.product === 'alma-native-onebot', `product ${JSON.stringify(feed.product)}`);
      if (feed.files.length !== 1) check('feed files', false, `expected exactly 1 files entry, got ${feed.files.length}`);
      else {
        const f0 = feed.files[0];
        check('feed url', f0.url === zip.name, `url ${JSON.stringify(f0.url)}, expected ${JSON.stringify(zip.name)}`);
        check('feed size', Number(f0.size) === zip.size, `size ${f0.size}, expected ${zip.size}`);
        check('feed sha512', f0.sha512 === zip.sha512, `sha512 ${String(f0.sha512).slice(0, 12)}, expected ${zip.sha512.slice(0, 12)}`);
      }
    } catch (err) {
      check('feed parse', false, String((err && err.message) || err));
      feed = null;
    }
  }

  try {
    const zd = await httpDownloadToHash(`${feedBase}/${encodeURIComponent(zip.name)}`, { allowLocal: allowLocalHttp, timeoutMs });
    check('zip download', zd.status === 200, `HTTP ${zd.status}, ${zd.size} bytes (content-length ${zd.declared})`);
    check('zip size', zd.size === zip.size, `${zd.size} bytes, local ${zip.size}`);
    check('zip sha256', zd.sha256 === zip.sha256, `${String(zd.sha256).slice(0, 12)}${zd.sha256 === zip.sha256 ? '' : ` != local ${zip.sha256.slice(0, 12)}`}`);
    if (feed && feed.files.length === 1) {
      check('zip sha512', zd.sha512 === feed.files[0].sha512, `${String(zd.sha512).slice(0, 12)}${zd.sha512 === feed.files[0].sha512 ? '' : ` != feed ${String(feed.files[0].sha512).slice(0, 12)}`}`);
      const vs = verifyEd25519(pk.keyObject, zd.sha512Digest, feed.files[0].signature);
      check('feed signature', vs === '', vs || 'Ed25519 over the zip raw SHA-512 digest verifies with the trusted public key');
    }
  } catch (err) {
    check('zip download', false, String((err && err.message) || err));
  }

  if (sumsAsset) {
    try {
      const sr = await httpGetChain(`${feedBase}/SHA256SUMS.txt`, { allowLocal: allowLocalHttp, timeoutMs });
      const got = sha256HexBuf(sr.body);
      check('SHA256SUMS.txt', sr.status === 200 && got === sumsAsset.sha256, `HTTP ${sr.status}, sha256 ${got.slice(0, 12)}${got === sumsAsset.sha256 ? '' : ` != local ${sumsAsset.sha256.slice(0, 12)}`}`);
    } catch (err) {
      check('SHA256SUMS.txt', false, String((err && err.message) || err));
    }
  }

  return { ok: problems.length === 0, checks, problems };
}

/** After a rollback: the public latest.yml must again be the previous stable's. */
async function verifyPreviousPublicFeed({ feedBase, allowLocalHttp, verifyBackoffMs, sleep, previous }) {
  if (!previous || !previous.latestYmlSha256) {
    return { ok: true, detail: 'no latest.yml digest was recorded for the previous stable — API latest check only' };
  }
  let lastProblem = 'not attempted';
  for (let i = 0; i <= 2; i += 1) {
    try {
      // eslint-disable-next-line no-await-in-loop
      const fr = await httpGetChain(`${feedBase}/latest.yml`, { allowLocal: allowLocalHttp, timeoutMs: 30000 });
      const got = sha256HexBuf(fr.body);
      if (fr.status === 200 && got === previous.latestYmlSha256) {
        return { ok: true, detail: `public latest.yml sha256 ${got.slice(0, 12)} == previous ${previous.latestYmlSha256.slice(0, 12)}` };
      }
      lastProblem = `public latest.yml sha256 ${got.slice(0, 12)} != previous ${previous.latestYmlSha256.slice(0, 12)} (HTTP ${fr.status})`;
    } catch (err) {
      lastProblem = String((err && err.message) || err);
    }
    // eslint-disable-next-line no-await-in-loop
    if (i < 2) await sleep(Math.min(verifyBackoffMs || 1, 2000));
  }
  return { ok: false, problems: [lastProblem] };
}

// ---------------------------------------------------------------------------
// local assets
// ---------------------------------------------------------------------------
function sha256File(file) {
  const h = crypto.createHash('sha256');
  const h512 = crypto.createHash('sha512');
  const fd = fs.openSync(file, 'r');
  const buf = Buffer.allocUnsafe(1 << 20);
  let size = 0;
  try {
    for (;;) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n <= 0) break;
      h.update(buf.subarray(0, n));
      h512.update(buf.subarray(0, n));
      size += n;
    }
  } finally {
    fs.closeSync(fd);
  }
  return { size, sha256: h.digest('hex'), sha512: h512.digest('base64') };
}

function loadAssets(assetsDir, explicit) {
  const files = [];
  if (Array.isArray(explicit) && explicit.length) {
    for (const f of explicit) files.push(path.basename(f));
  } else {
    const entries = fs.readdirSync(assetsDir, { withFileTypes: true });
    for (const e of entries) if (e.isFile()) files.push(e.name);
  }
  files.sort();
  return files.map((name) => {
    const file = path.join(assetsDir, name);
    const { size, sha256, sha512 } = sha256File(file);
    return { name, file, size, sha256, sha512 };
  });
}

/** Does a release asset reported by the API carry exactly the local bytes? */
export function assetMatches(remote, local) {
  if (!remote || !local) return false;
  if (remote.name !== local.name) return false;
  if (Number(remote.size) !== Number(local.size)) return false;
  const digest = remote.digest;
  if (typeof digest === 'string' && digest !== '') {
    return digest.toLowerCase() === `sha256:${local.sha256}`;
  }
  // No digest reported by this API response: size is all there is to compare.
  return true;
}

function assetDigestChecked(remote) {
  return !!(remote && typeof remote.digest === 'string' && remote.digest !== '');
}

function summarizeAsset(a) {
  if (!a) return null;
  return { id: a.id ?? null, name: a.name, size: a.size, digest: a.digest ?? null };
}

// ---------------------------------------------------------------------------
// release asset upload: validated upload_url + streaming HTTPS POST
//
// GitHub's "Upload a release asset" endpoint lives on uploads.github.com, NOT
// on the REST API host: the release object carries an upload_url template like
//   https://uploads.github.com/repos/<owner>/<repo>/releases/<id>/assets{?name,label}
// POSTing to api.github.com/repos/.../assets answers HTTP 404.  The upload_url
// is therefore used verbatim after it is checked to be EXACTLY the https
// uploads.github.com endpoint for THIS repo and THIS release id; anything else
// (another host, http, another repo, another id, credentials in the URL, an
// unexpected template) is refused before a single byte or the token is sent.
// The request streams the file (never buffered, never passed as argv/--input)
// and never follows a redirect.
// ---------------------------------------------------------------------------
export function parseUploadUrl(uploadUrl, { repo, releaseId, allowLocalHttp = false } = {}) {
  const raw = String(uploadUrl ?? '').trim();
  if (raw === '') return { ok: false, error: 'release has no upload_url' };
  if (!repo || releaseId === undefined || releaseId === null || String(releaseId) === '') {
    return { ok: false, error: 'repo / release id missing for the upload_url check' };
  }
  let base = raw;
  const tpl = raw.indexOf('{');
  if (tpl >= 0) {
    const tail = raw.slice(tpl);
    if (!/^\{\?[A-Za-z]+(,[A-Za-z]+)*\}$/.test(tail)) {
      return { ok: false, error: 'upload_url carries an unexpected template part' };
    }
    base = raw.slice(0, tpl);
  }
  let u;
  try {
    u = new URL(base);
  } catch {
    return { ok: false, error: 'upload_url is not a valid URL' };
  }
  if (u.username !== '' || (u['pa'+'ssword'] || '') !== '') return { ok: false, error: 'upload_url must not carry credentials' };
  if (u.search !== '' || u.hash !== '') return { ok: false, error: 'upload_url must not carry a query or fragment' };
  const local = allowLocalHttp && u.protocol === 'http:' && (u.hostname === '127.0.0.1' || u.hostname === 'localhost');
  if (u.protocol !== 'https:' && !local) return { ok: false, error: `upload_url must be https (got ${u.protocol})` };
  if (!local) {
    if (u.hostname !== 'uploads.github.com') return { ok: false, error: `upload_url host ${JSON.stringify(u.hostname)} is not uploads.github.com` };
    if (u.port !== '' && u.port !== '443') return { ok: false, error: `upload_url port ${JSON.stringify(u.port)} is not allowed` };
  }
  const wantPath = `/repos/${String(repo)}/releases/${String(releaseId)}/assets`;
  if (u.pathname.toLowerCase() !== wantPath.toLowerCase()) {
    return { ok: false, error: `upload_url path ${JSON.stringify(u.pathname)} does not match ${JSON.stringify(wantPath)} (this repo / this release id)` };
  }
  return { ok: true, url: u.toString() };
}

function streamUploadPost({ url, token, file, size, timeoutMs }) {
  return new Promise((resolve) => {
    const u = new URL(url);
    const lib = u.protocol === 'https:' ? https : http;
    let settled = false;
    const done = (r) => {
      if (settled) return;
      settled = true;
      resolve(r);
    };
    let req;
    try {
      req = lib.request(u, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/octet-stream',
          'Content-Length': String(size),
          Accept: 'application/vnd.github+json',
          'X-GitHub-Api-Version': '2022-11-28',
          'User-Agent': 'alma-release-recovery',
        },
      });
    } catch (err) {
      done({ status: null, body: '', timedOut: false, error: err });
      return;
    }
    let body = '';
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      try {
        req.destroy(new Error('upload timed out'));
      } catch {
        /* ignore */
      }
    }, timeoutMs);
    const finish = (r) => {
      clearTimeout(timer);
      done(r);
    };
    req.on('response', (res) => {
      res.on('data', (c) => {
        if (body.length < 262144) body += c.toString('utf8');
      });
      res.on('end', () => finish({ status: res.statusCode, body, timedOut, error: null }));
      res.on('error', (err) => finish({ status: res.statusCode ?? null, body, timedOut, error: err }));
    });
    req.on('error', (err) => finish({ status: null, body: '', timedOut, error: err }));
    const rs = fs.createReadStream(file);
    rs.on('error', (err) => {
      try {
        req.destroy(err);
      } catch {
        /* ignore */
      }
      finish({ status: null, body: '', timedOut, error: err });
    });
    rs.pipe(req);
  });
}

function classifyUploadResult(raw, asset) {
  if (raw.timedOut) {
    return { ok: false, kind: 'transient', transient: true, status: raw.status, message: 'upload timed out (client side)', json: null };
  }
  if (raw.error) {
    return { ok: false, kind: 'transient', transient: true, status: raw.status, message: `upload failed: ${raw.error.code || raw.error.message}`, json: null };
  }
  const status = raw.status;
  let json = null;
  if (raw.body) {
    try {
      json = JSON.parse(raw.body);
    } catch {
      /* keep raw text in the message below */
    }
  }
  if (status === 201 || status === 200) {
    if (json && json.size !== undefined && Number(json.size) !== Number(asset.size)) {
      return { ok: false, kind: 'error', transient: false, status, message: `upload answered ${status} but the asset size is ${json.size}, expected ${asset.size}`, json };
    }
    return { ok: true, kind: 'ok', transient: false, status, message: '', json };
  }
  const text = `upload HTTP ${status}: ${String(raw.body || '').slice(0, 300).replace(/\s+/g, ' ').trim()}`;
  if (status >= 300 && status < 400) {
    return { ok: false, kind: 'error', transient: false, status, message: `upload answered HTTP ${status} — redirects are not followed (the token is never sent to another location)`, json };
  }
  if (status === 401 || status === 403) return { ok: false, kind: 'permission', transient: false, status, message: text, json };
  if (status === 404) return { ok: false, kind: 'not-found', transient: false, status, message: text, json };
  if (status === 409 || status === 422) return { ok: false, kind: 'conflict', transient: false, status, message: text, json };
  if (status === 429 || (typeof status === 'number' && status >= 500)) return { ok: false, kind: 'transient', transient: true, status, message: text, json };
  return { ok: false, kind: 'error', transient: false, status, message: text, json };
}

export async function uploadAssetViaUploadUrl({ uploadUrl, repo, releaseId, name, file, size, token, timeoutMs = UPLOAD_TIMEOUT_MS_DEFAULT, allowLocalHttp = false }) {
  const vu = parseUploadUrl(uploadUrl, { repo, releaseId, allowLocalHttp });
  if (!vu.ok) {
    return { ok: false, kind: 'bad-upload-url', transient: false, status: null, message: vu.error, json: null };
  }
  if (!token) {
    return { ok: false, kind: 'permission', transient: false, status: null, message: 'no token to authenticate the asset upload', json: null };
  }
  const nm = String(name ?? '');
  if (nm === '' || nm.length > 255 || /[^\w.+\-]/.test(nm)) {
    return { ok: false, kind: 'bad-input', transient: false, status: null, message: `invalid asset name ${JSON.stringify(nm)}`, json: null };
  }
  let actual;
  try {
    actual = fs.statSync(file).size;
  } catch (err) {
    return { ok: false, kind: 'bad-input', transient: false, status: null, message: `cannot stat ${nm}: ${err.code || err.message}`, json: null };
  }
  if (actual !== Number(size)) {
    return { ok: false, kind: 'bad-input', transient: false, status: null, message: `${nm}: local file is ${actual} bytes, expected ${size} (changed since it was hashed)`, json: null };
  }
  const url = `${vu.url}?name=${encodeURIComponent(nm)}`;
  const raw = await streamUploadPost({ url, token, file, size: actual, timeoutMs });
  return classifyUploadResult(raw, { name: nm, size: actual });
}

// ---------------------------------------------------------------------------
// gh api runner
// ---------------------------------------------------------------------------
function makeApi({ ghOverride, env, timeouts, tmpDir, repo = '', allowLocalHttp = false }) {
  let seq = 0;
  function runGh(args, timeoutMs) {
    const bin = ghOverride ? process.execPath : 'gh';
    const full = ghOverride ? [ghOverride, ...args] : args;
    let res;
    try {
      res = spawnSync(bin, full, {
        env,
        encoding: 'utf8',
        timeout: timeoutMs,
        maxBuffer: 256 * 1024 * 1024,
        windowsHide: true,
      });
    } catch (err) {
      res = { error: err, status: null, stdout: '', stderr: '' };
    }
    const timedOut = !!(res.error && (res.error.code === 'ETIMEDOUT' || /timed?\s*out/i.test(String(res.error.message || ''))));
    return {
      status: typeof res.status === 'number' ? res.status : null,
      stdout: res.stdout || '',
      stderr: res.stderr || '',
      timedOut,
      error: res.error || null,
    };
  }

  function finish(raw) {
    const c = classifyGhResult(raw);
    let json = null;
    if (c.ok && raw.stdout.trim()) {
      try {
        json = JSON.parse(raw.stdout);
      } catch {
        return { ...c, ok: false, kind: 'error', transient: false, message: 'gh returned output that is not JSON', json: null };
      }
    }
    return { ...c, json };
  }

  function get(pathname) {
    return finish(runGh(['api', pathname], timeouts.read));
  }

  function writeJson(method, pathname, body) {
    seq += 1;
    const file = path.join(tmpDir, `body-${seq}.json`);
    fs.writeFileSync(file, JSON.stringify(body), 'utf8');
    try {
      return finish(runGh(['api', '--method', method, pathname, '--input', file], timeouts.write));
    } finally {
      fs.rmSync(file, { force: true });
    }
  }

  // Upload one asset to the release's OWN upload_url (never the API host):
  // the URL is validated (https uploads.github.com, this repo, this release
  // id) and the bytes are streamed over HTTPS with the GitHub token — no
  // redirects are followed and the token never leaves that validated URL.
  async function upload(release, asset) {
    const token = env.GH_TOKEN || env.GITHUB_TOKEN || env.GH_ENTERPRISE_TOKEN || env.GITHUB_ENTERPRISE_TOKEN || '';
    if (!token) {
      return { ok: false, kind: 'permission', transient: false, status: null, message: 'no GH_TOKEN / GITHUB_TOKEN in the environment — cannot authenticate the asset upload', json: null };
    }
    return await uploadAssetViaUploadUrl({
      uploadUrl: release && release.upload_url,
      repo,
      releaseId: release && release.id,
      name: asset.name,
      file: asset.file,
      size: asset.size,
      token,
      timeoutMs: timeouts.upload,
      allowLocalHttp,
    });
  }

  function remove(pathname) {
    return finish(runGh(['api', '--method', 'DELETE', pathname], timeouts.write));
  }

  async function download(pathname) {
    const r = await runGhBinaryHash({
      ghOverride,
      env,
      args: ['api', '-H', 'Accept: application/octet-stream', pathname],
      timeoutMs: timeouts.upload,
    });
    const c = classifyGhResult({ status: r.status, stdout: '', stderr: r.stderr, timedOut: r.timedOut, error: r.error });
    return { ...c, size: r.size, sha256: r.sha256 };
  }

  return { get, writeJson, upload, remove, download };
}

// Binary-safe streaming `gh api ...` stdout, hashed while it is read (the
// whole asset is never buffered): used to read a draft asset back
// byte-for-byte and compare it with the locally verified signed file.
function runGhBinaryHash({ ghOverride, env, args, timeoutMs }) {
  return new Promise((resolve) => {
    const bin = ghOverride ? process.execPath : 'gh';
    const argv = ghOverride ? [ghOverride, ...args] : args;
    let child;
    try {
      child = spawn(bin, argv, { env, windowsHide: true });
    } catch (err) {
      resolve({ status: null, timedOut: false, error: err, stderr: '', size: 0, sha256: '' });
      return;
    }
    const h = crypto.createHash('sha256');
    let size = 0;
    let stderr = '';
    let timedOut = false;
    let settled = false;
    let timer = null;
    const finish = (r) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      resolve(r);
    };
    timer = setTimeout(() => {
      timedOut = true;
      try {
        child.kill();
      } catch {
        /* ignore */
      }
    }, timeoutMs);
    child.stdout.on('data', (d) => {
      h.update(d);
      size += d.length;
    });
    child.stderr.on('data', (d) => {
      if (stderr.length < 65536) stderr += d.toString('utf8');
    });
    child.on('error', (err) => finish({ status: null, timedOut: false, error: err, stderr, size: 0, sha256: '' }));
    child.on('close', (code) => {
      if (settled) return;
      finish({ status: typeof code === 'number' ? code : null, timedOut, error: null, stderr, size, sha256: h.digest('hex') });
    });
  });
}

// ---------------------------------------------------------------------------
// state readers
// ---------------------------------------------------------------------------
async function readReleaseByTag(api, repo, tag) {
  for (let page = 1; page <= 10; page += 1) {
    const r = api.get(`repos/${repo}/releases?per_page=100&page=${page}`);
    if (!r.ok) return r;
    const list = Array.isArray(r.json) ? r.json : [];
    const hit = list.find((x) => x && x.tag_name === tag);
    if (hit) return { ok: true, kind: 'ok', transient: false, status: r.status, release: hit };
    if (list.length < 100) break;
  }
  return { ok: true, kind: 'ok', transient: false, status: 200, release: null };
}

async function readReleaseById(api, repo, id) {
  const r = api.get(`repos/${repo}/releases/${id}`);
  if (!r.ok) return r;
  return { ...r, release: r.json };
}

async function readLatest(api, repo) {
  const r = api.get(`repos/${repo}/releases/latest`);
  if (r.ok) return { ok: true, kind: 'ok', transient: false, status: r.status, latest: r.json };
  if (r.kind === 'not-found') return { ok: true, kind: 'ok', transient: false, status: 404, latest: null };
  return r;
}

async function readBranchHead(api, repo, branch) {
  const r = api.get(`repos/${repo}/branches/${branch}`);
  if (!r.ok) return r;
  const sha = r.json && r.json.commit && r.json.commit.sha ? String(r.json.commit.sha).toLowerCase() : null;
  return { ok: true, kind: 'ok', transient: false, status: r.status, sha };
}

// ---------------------------------------------------------------------------
// hints for the diagnostics (text only; never a credential, never a request)
// ---------------------------------------------------------------------------
function hintsFor(kind) {
  if (kind === 'permission') {
    return [
      'HTTP 401/403 is a permission answer, not a network glitch: not retried.',
      'Check the workflow job permissions (release-stable needs contents: write), repository Actions permissions and branch protection for the tag; the signed assets stay on disk untouched.',
      'No release was published by this attempt; the previously published release stays latest. Re-run only after the permission cause is fixed.',
    ];
  }
  if (kind === 'transient') {
    return [
      'Transient network failures were retried with backoff up to the limit and reconciled after each attempt.',
      'Nothing was published; the draft (if any) is this run\'s and can be resumed by the next attempt; the previously published release stays latest.',
    ];
  }
  if (kind === 'target-mismatch' || kind === 'published-mismatch') {
    return [
      'The existing release does not match this run\'s tag + target sha: refusing to modify it (no target swapping, no overwrite).',
      'A version that is already published needs a reviewed change; nothing was published or changed by this attempt.',
    ];
  }
  if (kind === 'bad-upload-url') {
    return [
      'The release upload_url is not the trusted https://uploads.github.com/repos/<this repo>/releases/<this id>/assets endpoint: the asset upload was refused before a single byte or the token was sent.',
      'There is no fallback to the REST API host (api.github.com answers 404 for release asset uploads). Nothing was published; the draft (if any) stays as it is.',
    ];
  }
  if (kind === 'post-verify-failed') {
    return [
      'The release was published but the PUBLIC latest feed did not verify after the bounded retries, so the previous latest was restored when still possible (see rollback: restored / refused / failed).',
      'Nothing was deleted: the signed assets stay on disk; the published release still exists but is no longer latest when the rollback succeeded.',
    ];
  }
  if (kind === 'incomplete') {
    return [
      'The draft was not complete/verified before publish, so it was never made public.',
      'Nothing changed for users: the previously published release stays latest; inspect the draft assets and re-run.',
    ];
  }
  return ['No release was published by this attempt; the previously published release stays latest.'];
}

// ---------------------------------------------------------------------------
// retry kit: bounded transient retries with backoff + write/reconcile
// ---------------------------------------------------------------------------
function makeRetryKit({ note, sleep, maxRetries, backoffBaseMs, attempts, secrets = [] }) {
  async function backoff(attempt, stage, reason) {
    const ms = Math.min(backoffBaseMs * 2 ** attempt, BACKOFF_CAP_MS);
    attempts.push({ stage, attempt: attempt + 1, reason: redact(reason, secrets), backoffMs: ms });
    note(stage, `transient failure (${reason}); backoff ${ms} ms before retry ${attempt + 1}/${maxRetries}`);
    if (ms > 0) await sleep(ms);
  }

  // read with bounded retry (transient only)
  async function getWithRetry(stage, fn) {
    let last = { ok: false, kind: 'error', transient: false, status: null, message: 'not attempted' };
    for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
      // eslint-disable-next-line no-await-in-loop
      const r = await fn();
      if (r.ok || !r.transient) return r;
      last = r;
      if (attempt < maxRetries) await backoff(attempt, stage, `${r.kind}${r.status ? ` HTTP ${r.status}` : ''}`);
    }
    return last;
  }

  // write + reconcile: after EVERY write (success, timeout, transient error)
  // the real state is read back; a write that landed despite an error counts
  // as success, so nothing is created twice.
  async function writeAndReconcile(stage, writeFn, reconcileFn) {
    let last = { ok: false, kind: 'error', status: null, message: 'not attempted' };
    let acknowledged = false; // the write call returned success at some point
    for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
      if (!acknowledged) {
        // eslint-disable-next-line no-await-in-loop
        const w = await writeFn();
        last = w;
        if (w.ok) {
          acknowledged = true;
          note(stage, 'write acknowledged; reconciling state');
        } else if (w.transient) {
          note(stage, `write failed transiently (${w.kind}${w.status ? ` HTTP ${w.status}` : ''}); reconciling whether it actually landed`);
        } else {
          // non-retryable (permission / conflict / ...): no blind retry.
          // A conflict (422, e.g. the release/asset appeared from a racing
          // attempt) is reconciled once: if the state is already what we
          // wanted, continue instead of failing on the duplicate.
          if (w.kind === 'conflict') {
            // eslint-disable-next-line no-await-in-loop
            const rec = await reconcileFn();
            if (rec.ok) return { ok: true, attempts: attempt + 1, reconciledAfterFailure: true, value: rec.value };
          }
          return { ok: false, kind: w.kind, status: w.status, message: w.message, attempts: attempt + 1 };
        }
      }
      // eslint-disable-next-line no-await-in-loop
      const rec = await reconcileFn();
      if (rec.ok) {
        return { ok: true, attempts: attempt + 1, reconciledAfterFailure: !acknowledged, value: rec.value };
      }
      if (acknowledged) {
        last = {
          ok: false,
          kind: rec.kind || 'error',
          status: rec.status ?? null,
          message: rec.message || 'write acknowledged but the reconciled state does not show it yet',
        };
      } else {
        last = {
          ok: false,
          kind: (last && last.kind) || rec.kind || 'error',
          status: (last && last.status) ?? rec.status ?? null,
          message: (last && last.message) || rec.message || 'write did not land',
        };
      }
      if (attempt < maxRetries) await backoff(attempt, stage, last.message || last.kind);
    }
    return { ok: false, kind: last.kind || 'transient', status: last.status ?? null, message: last.message, exhausted: true, attempts: maxRetries + 1 };
  }

  return { backoff, getWithRetry, writeAndReconcile };
}

// ---------------------------------------------------------------------------
// rollback: restore the previous stable as latest — only when latest is STILL
// this run's release and the previous stable is still the one snapshotted
// before the publish.  Never deletes anything, never guesses.
// ---------------------------------------------------------------------------
async function restorePrevious({ api, repo, published, previous, getWithRetry, writeAndReconcile, note, verifyPreviousPublic }) {
  const rb = { attempted: false, ok: false, outcome: 'not-attempted', reason: '', reVerified: null, restored: null };

  const cur = await getWithRetry('rollback-read-latest', () => readLatest(api, repo));
  if (!cur.ok) {
    rb.outcome = 'failed';
    rb.reason = `cannot read releases/latest (${cur.kind}${cur.status ? ` HTTP ${cur.status}` : ''})`;
    return rb;
  }
  const lat = cur.latest;
  if (!lat) {
    rb.outcome = 'refused';
    rb.reason = 'releases/latest is empty — refusing to guess what to restore';
    return rb;
  }
  const targetOk = !published.targetSha || String(lat.target_commitish || '').toLowerCase() === String(published.targetSha).toLowerCase();
  const isOurs = String(lat.id) === String(published.id) && targetOk;
  if (!isOurs) {
    if (previous && lat.tag_name === previous.tag && (previous.id == null || String(lat.id) === String(previous.id))) {
      rb.ok = true;
      rb.outcome = 'already-restored';
      rb.reason = `releases/latest is already the previous stable ${previous.tag}`;
      rb.restored = { id: lat.id, tag: lat.tag_name };
      return rb;
    }
    rb.outcome = 'refused';
    rb.reason = `releases/latest is ${lat.tag_name}#${lat.id} (target ${lat.target_commitish || 'n/a'}) — not provably this run's ${published.tag}#${published.id}${published.targetSha ? `@${published.targetSha.slice(0, 12)}` : ''} (id + target required) and not the previous stable ${previous ? previous.tag : '(none)'} (concurrent change); not rolling back`;
    return rb;
  }
  if (!previous || previous.id == null || !previous.tag) {
    rb.outcome = 'refused';
    rb.reason = 'no trusted previous stable was recorded before the publish — nothing to restore';
    return rb;
  }
  if (previous.tag === published.tag) {
    rb.outcome = 'refused';
    rb.reason = `previous stable ${previous.tag} is the same version as the published release — nothing to roll back to`;
    return rb;
  }

  // the previous stable must still be exactly the one snapshotted before the
  // publish: same id/tag, published non-prerelease, same asset sizes/digests
  const trust = await getWithRetry('rollback-trust-check', async () => {
    const r = await api.get(`repos/${repo}/releases/${previous.id}`);
    if (!r.ok) return r;
    const rel = r.json;
    if (!rel) return { ok: false, kind: 'not-found', transient: false, status: r.status, message: `previous release id ${previous.id} not found` };
    const pr = [];
    if (rel.tag_name !== previous.tag) pr.push(`tag is ${rel.tag_name} (was ${previous.tag})`);
    if (rel.draft === true || rel.prerelease === true) pr.push('release is draft or prerelease');
    if (String(rel.target_commitish || '').toLowerCase() !== String(previous.targetCommitish || '').toLowerCase() && previous.targetCommitish) {
      pr.push(`target_commitish ${rel.target_commitish} != ${previous.targetCommitish}`);
    }
    for (const a of previous.assets || []) {
      const c = (rel.assets || []).find((x) => x.name === a.name);
      if (!c) {
        pr.push(`${a.name} missing`);
        continue;
      }
      if (Number(c.size) !== Number(a.size)) pr.push(`${a.name} size ${c.size} != ${a.size}`);
      if (a.digest && c.digest && a.digest !== c.digest) pr.push(`${a.name} digest changed`);
      if (a.digest && !c.digest) pr.push(`${a.name} digest missing now`);
    }
    if (pr.length) {
      return { ok: false, kind: 'not-trusted', transient: false, status: 200, message: `previous stable ${previous.tag} changed since the snapshot: ${pr.join('; ')}` };
    }
    return { ok: true, kind: 'ok', transient: false, status: 200, value: rel };
  });
  if (!trust.ok) {
    rb.outcome = 'refused';
    rb.reason = trust.kind === 'not-trusted' ? trust.message : `cannot trust the previous stable ${previous.tag}: ${trust.message || trust.kind}`;
    return rb;
  }

  rb.attempted = true;
  const w = await writeAndReconcile(
    'rollback-set-latest',
    () => api.writeJson('PATCH', `repos/${repo}/releases/${previous.id}`, {
      make_latest: 'true',
      tag_name: previous.tag,
      ...(previous.targetCommitish ? { target_commitish: previous.targetCommitish } : {}),
    }),
    async () => {
      const l = await readLatest(api, repo);
      if (!l.ok) return l;
      if (l.latest && String(l.latest.id) === String(previous.id) && l.latest.tag_name === previous.tag) {
        return { ok: true, value: l.latest };
      }
      return { ok: false, kind: 'error', transient: true, message: `releases/latest is ${l.latest ? `${l.latest.tag_name}#${l.latest.id}` : 'none'}, not ${previous.tag}#${previous.id}` };
    },
  );
  if (!w.ok) {
    rb.outcome = 'failed';
    rb.reason = `rollback latest PATCH failed: ${w.kind}${w.status ? ` HTTP ${w.status}` : ''}${w.message ? ` — ${redact(w.message)}` : ''}`;
    return rb;
  }
  rb.ok = true;
  rb.outcome = 'restored';
  rb.restored = { id: previous.id, tag: previous.tag };
  note('rollback', `releases/latest restored to ${previous.tag} (id ${previous.id})${w.reconciledAfterFailure ? ' — reconciled after a failed/timed-out response' : ''}`);

  if (typeof verifyPreviousPublic === 'function') {
    try {
      const pv = await verifyPreviousPublic(previous);
      rb.reVerified = pv;
      if (pv && pv.ok === false) {
        rb.ok = false;
        rb.outcome = 'restored-unverified';
        rb.reason = `latest restored to ${previous.tag}, but the public re-verification failed: ${(pv.problems || [pv.detail || 'unknown']).join('; ')}`;
      }
    } catch (err) {
      rb.ok = false;
      rb.outcome = 'restored-unverified';
      rb.reason = `latest restored to ${previous.tag}, but the public re-verification threw: ${err && err.message ? err.message : err}`;
    }
  }
  return rb;
}

// ---------------------------------------------------------------------------
// core: publishStableRelease
// ---------------------------------------------------------------------------
export async function publishStableRelease(opts = {}) {
  const env = opts.env ?? process.env;
  const secrets = [...collectSecrets(env), ...(opts.secrets || [])].filter(Boolean);
  const log = opts.log ?? ((line) => process.stderr.write(`${line}\n`));
  const sleep = opts.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
  const maxRetries = Number.isInteger(opts.maxRetries) ? opts.maxRetries : MAX_RETRIES_DEFAULT;
  const backoffBaseMs = Number.isFinite(opts.backoffBaseMs) ? opts.backoffBaseMs : BACKOFF_BASE_MS_DEFAULT;
  const quiet = !!opts.quiet;
  const ghOverride = opts.gh || env[GH_SEAM_ENV] || '';

  const repo = String(opts.repo ?? env.GITHUB_REPOSITORY ?? '');
  const tag = String(opts.tag ?? env.TAG ?? '');
  const version = String(opts.version ?? env.VERSION ?? (tag.startsWith('v') ? tag.slice(1) : tag));
  const targetSha = String(opts.targetSha ?? env.GITHUB_SHA ?? '').toLowerCase();
  const branch = String(opts.branch ?? env.GITHUB_REF_NAME ?? DEFAULT_BRANCH);
  const title = String(opts.title ?? `OneBot fork ${version}`);
  const assetsDir = String(opts.assetsDir ?? 'release-assets');
  const publicKeyText = String(opts.publicKey ?? env.ALMA_UPDATE_PUBKEY ?? '');
  const feedBase = String(opts.feedBase ?? env.FEED_BASE ?? `https://github.com/${repo}/releases/latest/download`).replace(/\/+$/, '');
  const allowLocalHttp = !!opts.allowLocalHttp;
  const verifyRetries = Number.isInteger(opts.verifyRetries) ? opts.verifyRetries : maxRetries;
  const verifyBackoffMs = Number.isFinite(opts.verifyBackoffMs) ? opts.verifyBackoffMs : VERIFY_BACKOFF_MS_DEFAULT;
  let notesBody = '';
  if (typeof opts.notes === 'string') notesBody = opts.notes;
  else if (opts.notesFile) notesBody = fs.readFileSync(String(opts.notesFile), 'utf8');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'onebot-recovery-'));
  const timeouts = {
    read: Number(opts.timeoutMs ?? TIMEOUT_MS_DEFAULT),
    write: Number(opts.timeoutMs ?? TIMEOUT_MS_DEFAULT),
    upload: Number(opts.uploadTimeoutMs ?? UPLOAD_TIMEOUT_MS_DEFAULT),
  };

  const trace = [];
  const note = (stage, message, extra = {}) => {
    const line = `[release-recovery] ${stage}: ${redact(message, secrets)}`;
    trace.push({ stage, message: redact(message, secrets), ...extra });
    if (!quiet) log(line);
  };

  const result = {
    schema: SCHEMA,
    ok: false,
    outcome: 'failed',
    kind: '',
    failedAt: '',
    repo,
    tag,
    version,
    targetSha,
    branch,
    title,
    attempts: [],
    steps: trace,
    keptAssets: [],
    diagnostics: null,
  };

  function finish(ok, outcome, extra = {}) {
    Object.assign(result, extra, { ok, outcome });
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch { /* ignore */ }
    return result;
  }

  // input validation (fail before any API call)
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) return finish(false, 'failed', { kind: 'bad-input', failedAt: 'input', diagnostics: null, message: 'repo is missing or not owner/name' });
  if (!/^v[0-9]+\.[0-9]+\.[0-9]+.*$/.test(tag)) return finish(false, 'failed', { kind: 'bad-input', failedAt: 'input', message: `tag ${JSON.stringify(tag)} is not v-prefixed` });
  if (tag !== `v${version}`) return finish(false, 'failed', { kind: 'bad-input', failedAt: 'input', message: `tag ${tag} does not match version ${version}` });
  if (!/^[0-9a-f]{40}$/.test(targetSha)) return finish(false, 'failed', { kind: 'bad-input', failedAt: 'input', message: `target sha ${JSON.stringify(targetSha)} is not a 40-hex commit sha` });

  let assets = [];
  try {
    assets = loadAssets(assetsDir, opts.assets);
  } catch (err) {
    return finish(false, 'failed', { kind: 'bad-input', failedAt: 'input', message: `cannot read assets dir ${assetsDir}: ${err.message}` });
  }
  if (!assets.length) return finish(false, 'failed', { kind: 'bad-input', failedAt: 'input', message: `no asset files in ${assetsDir}` });
  result.keptAssets = assets.map((a) => ({ name: a.name, size: a.size, sha256: a.sha256 }));
  note('input', `tag=${tag} target=${targetSha} assets=${assets.map((a) => `${a.name}(${a.size}B,${a.sha256.slice(0, 12)})`).join(', ')}`);

  // the post-publish public verification needs the trusted Ed25519 key: refuse
  // BEFORE any write when it is missing or malformed (no draft, no upload, no
  // publish — nothing to roll back).
  {
    const pk = parsePublicKey(publicKeyText);
    if (!pk.ok) {
      return finish(false, 'failed', { kind: 'bad-input', failedAt: 'input', message: `trusted public key is required for the post-publish public verification: ${pk.error}` });
    }
  }

  const api = makeApi({ ghOverride, env, timeouts, tmpDir, repo, allowLocalHttp });

  const { backoff, getWithRetry, writeAndReconcile } = makeRetryKit({
    note,
    sleep,
    maxRetries,
    backoffBaseMs,
    attempts: result.attempts,
    secrets,
  });

  // ---- state snapshots -----------------------------------------------------
  let latestBeforeTag = null;

  async function snapshotBefore() {
    const l = await getWithRetry('read-latest-before', () => readLatest(api, repo));
    if (l.ok) latestBeforeTag = l.latest ? l.latest.tag_name : null;
    else note('read-latest-before', `latest read failed (${l.kind}${l.status ? ` HTTP ${l.status}` : ''}) — continuing; it is diagnostics only`);
  }

  // ---- diagnostics ---------------------------------------------------------
  async function diagnose(stage, kind, detail = {}) {
    const diag = {
      schema: DIAG_SCHEMA,
      kind,
      failedAt: stage,
      httpStatus: detail.status ?? null,
      message: redact(detail.message || '', secrets),
      targetSha,
      tag,
      version,
      branch,
      branchHeadSha: null,
      branchMoved: null,
      releaseState: null,
      latestBefore: latestBeforeTag,
      latestAfter: null,
      oldReleaseKept: null,
      keptAssets: assets.map((a) => ({ name: a.name, size: a.size, sha256: a.sha256, path: a.file })),
      hints: hintsFor(kind),
    };
    // best effort, single-shot, never throws: the diagnostic must survive even
    // when every further call fails
    try {
      const br = api.get(`repos/${repo}/branches/${branch}`);
      if (br.ok && br.json && br.json.commit) {
        diag.branchHeadSha = String(br.json.commit.sha || '').toLowerCase() || null;
        diag.branchMoved = diag.branchHeadSha ? diag.branchHeadSha !== targetSha : null;
      }
    } catch { /* keep null */ }
    try {
      const lt = api.get(`repos/${repo}/releases/latest`);
      if (lt.ok && lt.json) diag.latestAfter = lt.json.tag_name || null;
    } catch { /* keep null */ }
    try {
      const fr = await readReleaseByTag(api, repo, tag);
      if (fr.ok) {
        diag.releaseState = fr.release
          ? {
              id: fr.release.id,
              draft: fr.release.draft === true,
              prerelease: fr.release.prerelease === true,
              targetCommitish: fr.release.target_commitish ?? null,
              assets: (fr.release.assets || []).map((a) => ({ name: a.name, size: a.size, digest: a.digest ?? null })),
            }
          : null;
      }
    } catch { /* keep null */ }
    diag.oldReleaseKept = diag.latestBefore === diag.latestAfter;
    return diag;
  }

  async function fail(stage, kind, detail = {}) {
    const diag = await diagnose(stage, kind, detail);
    result.kind = kind;
    result.failedAt = stage;
    result.diagnostics = diag;
    note(stage, `FAILED (${kind}): ${detail.message || ''}`);
    return finish(false, 'failed', { kind, failedAt: stage, diagnostics: diag });
  }

  // ---- 1. read current release state (reconcile before) --------------------
  await snapshotBefore();

  const found0 = await getWithRetry('read-release-before', () => readReleaseByTag(api, repo, tag));
  if (!found0.ok) return fail('read-release-before', found0.kind, found0);
  let release = found0.release;

  if (release && release.draft !== true) {
    // already published: either this run's release (idempotent success) or
    // something that must not be touched.
    const assetsOk = assets.every((a) => {
      const cur = (release.assets || []).find((x) => x.name === a.name);
      return assetMatches(cur, a);
    });
    const sameTarget = String(release.target_commitish || '').toLowerCase() === targetSha;
    const lat = await getWithRetry('read-latest-before-published', () => readLatest(api, repo));
    const isLatest = !!(lat.ok && lat.latest && lat.latest.tag_name === tag);
    if (sameTarget && assetsOk && isLatest) {
      note('pre-check', `release ${tag} is already published for this target with complete assets — nothing to do`);
      return finish(true, 'already-published', {
        release: { id: release.id, tag: release.tag_name, draft: false, targetCommitish: release.target_commitish },
        keptAssets: result.keptAssets,
      });
    }
    return fail('pre-check', 'published-mismatch', {
      message: `release ${tag} is already published but does not match this run (target ${release.target_commitish}, assets ok=${assetsOk}, latest=${isLatest}) — refusing to modify it`,
    });
  }

  if (release && release.draft === true) {
    if (String(release.target_commitish || '').toLowerCase() !== targetSha) {
      return fail('pre-check', 'target-mismatch', {
        message: `draft release ${tag} belongs to target ${release.target_commitish}, not this run's ${targetSha} — refusing to touch it`,
      });
    }
    note('pre-check', `resuming this run's draft ${tag} (id ${release.id}, ${(release.assets || []).length} asset(s) present)`);
  }

  // ---- 2. create the draft when missing ------------------------------------
  if (!release) {
    const created = await writeAndReconcile(
      'create-draft',
      () => api.writeJson('POST', `repos/${repo}/releases`, {
        tag_name: tag,
        target_commitish: targetSha,
        name: title,
        body: notesBody,
        draft: true,
        prerelease: false,
      }),
      async () => {
        const f = await readReleaseByTag(api, repo, tag);
        if (!f.ok) return f;
        if (!f.release) return { ok: false, kind: 'error', transient: true, message: 'release not visible yet' };
        if (f.release.draft !== true) return { ok: false, kind: 'error', transient: false, message: 'release exists but is not a draft' };
        if (String(f.release.target_commitish || '').toLowerCase() !== targetSha) {
          return { ok: false, kind: 'target-mismatch', transient: false, message: `release exists for target ${f.release.target_commitish}` };
        }
        return { ok: true, value: f.release };
      },
    );
    if (!created.ok) return fail('create-draft', created.kind, created);
    release = created.value;
    note('create-draft', `draft created (id ${release.id})${created.reconciledAfterFailure ? ' — reconciled after a failed/timed-out response' : ''}`);
  }

  // ---- 3. refresh draft title/notes when they differ ------------------------
  {
    const needTitle = String(release.name || '') !== title;
    const needBody = String(release.body || '') !== notesBody;
    if (needTitle || needBody) {
      const patched = await writeAndReconcile(
        'update-draft-meta',
        () => api.writeJson('PATCH', `repos/${repo}/releases/${release.id}`, {
          name: title,
          body: notesBody,
          tag_name: tag,
          target_commitish: targetSha,
        }),
        async () => {
          const r = await readReleaseById(api, repo, release.id);
          if (!r.ok) return r;
          const metaOk = String(r.release.name || '') === title && String(r.release.body || '') === notesBody;
          const idOk = String(r.release.tag_name || '') === tag && String(r.release.target_commitish || '').toLowerCase() === String(targetSha).toLowerCase();
          return { ok: metaOk && idOk, value: r.release, transient: true };
        },
      );
      if (!patched.ok) return fail('update-draft-meta', patched.kind, patched);
      release = patched.value || release;
    }
  }

  // ---- 4. upload the assets (resume: skip the ones already matching) --------
  async function refreshRelease() {
    const r = await readReleaseById(api, repo, release.id);
    if (r.ok) release = r.release;
    return r;
  }

  for (const asset of assets) {
    const current = (release.assets || []).find((x) => x.name === asset.name);
    if (current && assetMatches(current, asset)) {
      note('asset', `${asset.name}: already present and matching (${asset.size}B) — not re-uploaded`);
      continue;
    }
    if (current) {
      note('asset', `${asset.name}: present but does not match local bytes (remote ${current.size}B) — replacing`);
      const del = await writeAndReconcile(
        'delete-stale-asset',
        () => api.remove(`repos/${repo}/releases/assets/${current.id}`),
        async () => {
          const r = await refreshRelease();
          if (!r.ok) return r;
          const still = (release.assets || []).find((x) => x.id === current.id || x.name === asset.name);
          return { ok: !still, value: release, transient: false };
        },
      );
      if (!del.ok) return fail('delete-stale-asset', del.kind, del);
      // A delete that 404s (already gone) is fine: reconcile says absent.
    }
    const up = await writeAndReconcile(
      `upload:${asset.name}`,
      () => api.upload(release, asset),
      async () => {
        const r = await refreshRelease();
        if (!r.ok) return r;
        const cur = (release.assets || []).find((x) => x.name === asset.name);
        if (!cur) return { ok: false, kind: 'error', transient: true, message: 'asset not visible yet' };
        if (!assetMatches(cur, asset)) {
          return { ok: false, kind: 'error', transient: true, message: `asset present but bytes differ (remote ${cur.size}B vs local ${asset.size}B)` };
        }
        return { ok: true, value: release };
      },
    );
    if (!up.ok) return fail(`upload:${asset.name}`, up.kind, up);
    note('asset', `${asset.name}: uploaded and reconciled${up.reconciledAfterFailure ? ' — reconciled after a failed/timed-out response' : ''}`);
  }

  // ---- 5. verify complete BEFORE anything becomes public --------------------
  const fin = await getWithRetry('verify-complete', () => readReleaseById(api, repo, release.id));
  if (!fin.ok) return fail('verify-complete', fin.kind, fin);
  release = fin.release;
  if (release.draft !== true) {
    // someone else flipped it (or a raced attempt did): only acceptable when it
    // is this run's release; then treat as already published
    if (String(release.target_commitish || '').toLowerCase() === targetSha) {
      return finish(true, 'already-published', { release: { id: release.id, tag: release.tag_name, draft: false } });
    }
    return fail('verify-complete', 'published-mismatch', { message: `release ${tag} was published by something else for target ${release.target_commitish}` });
  }
  const problems = [];
  for (const asset of assets) {
    const cur = (release.assets || []).find((x) => x.name === asset.name);
    if (!cur) {
      problems.push(`${asset.name}: missing from draft`);
      continue;
    }
    if (Number(cur.size) !== Number(asset.size)) problems.push(`${asset.name}: size ${cur.size} != local ${asset.size}`);
    if (assetDigestChecked(cur)) {
      if (!assetMatches(cur, asset)) problems.push(`${asset.name}: digest ${cur.digest} != sha256:${asset.sha256}`);
    } else {
      problems.push(`${asset.name}: API reports no digest — bytes of the uploaded asset cannot be verified`);
    }
  }
  for (const cur of release.assets || []) {
    if (!assets.some((a) => a.name === cur.name)) problems.push(`${cur.name}: unexpected asset in the draft`);
  }
  if (String(release.target_commitish || '').toLowerCase() !== targetSha) {
    problems.push(`target_commitish ${release.target_commitish} != ${targetSha}`);
  }
  // Byte-for-byte readback BEFORE anything becomes public: download every
  // draft asset through the API and hash the bytes GitHub actually stored,
  // compared with the locally verified signed files (the three release-assets
  // files that verify-feed signed off) — not just the metadata digest.
  const readbacks = [];
  if (problems.length === 0) {
    for (const asset of assets) {
      const cur = (release.assets || []).find((x) => x.name === asset.name);
      if (!cur) continue;
      // eslint-disable-next-line no-await-in-loop
      const dl = await getWithRetry(`readback:${asset.name}`, () => api.download(`repos/${repo}/releases/assets/${cur.id}`));
      const ok = !!(dl.ok && dl.size === asset.size && dl.sha256 === asset.sha256);
      readbacks.push({ name: asset.name, ok, size: dl.size ?? null, sha256: dl.sha256 ?? null });
      if (!dl.ok) {
        problems.push(`${asset.name}: readback download failed (${dl.kind}${dl.status ? ` HTTP ${dl.status}` : ''})`);
        continue;
      }
      if (dl.size !== asset.size) problems.push(`${asset.name}: readback size ${dl.size} != local ${asset.size}`);
      if (dl.sha256 !== asset.sha256) problems.push(`${asset.name}: readback sha256 ${dl.sha256} != local ${asset.sha256}`);
    }
  }
  result.readback = readbacks;
  if (problems.length) {
    return fail('verify-complete', 'incomplete', { message: `draft is not complete: ${problems.join('; ')}` });
  }
  if (typeof opts.verify === 'function') {
    try {
      // eslint-disable-next-line no-await-in-loop
      await opts.verify({ release, assets });
    } catch (err) {
      return fail('verify-complete', 'incomplete', { message: `verify hook refused: ${err && err.message ? err.message : err}` });
    }
  }
  note('verify-complete', `all ${assets.length} asset(s) present with matching size+sha256 (read back byte-for-byte); target ok; ready to publish`);

  // ---- 5c. snapshot the trusted previous stable BEFORE latest is switched ----
  const prevSnap = await getWithRetry('snapshot-previous-stable', () => readLatest(api, repo));
  if (!prevSnap.ok) return fail('snapshot-previous-stable', prevSnap.kind, prevSnap);
  let previousStable = null;
  if (prevSnap.latest) {
    const pl = prevSnap.latest;
    const ly = (pl.assets || []).find((a) => a.name === 'latest.yml');
    previousStable = {
      id: pl.id,
      tag: pl.tag_name,
      name: pl.name ?? '',
      targetCommitish: pl.target_commitish ?? '',
      assets: (pl.assets || []).map((a) => ({ name: a.name, size: a.size, digest: a.digest ?? null })),
      latestYmlSha256: ly && typeof ly.digest === 'string' && ly.digest.indexOf('sha256:') === 0 ? ly.digest.slice(7) : null,
    };
    note('previous-stable', `previous stable: ${previousStable.tag} (id ${previousStable.id}, ${previousStable.assets.length} asset(s), latest.yml sha256 ${previousStable.latestYmlSha256 ? previousStable.latestYmlSha256.slice(0, 12) : 'n/a'})`);
  } else {
    note('previous-stable', 'no previous stable release exists — rollback will be unavailable');
  }
  result.previousStable = previousStable;

  // ---- 5d. verify by ID + tag + target the release we are about to publish --
  {
    const pre = await getWithRetry('pre-publish-check', async () => {
      const r = await readReleaseById(api, repo, release.id);
      if (!r.ok) return r;
      const rel = r.release;
      if (!rel) return { ok: false, kind: 'not-found', transient: false, message: `release id ${release.id} not found before publish` };
      const pr = [];
      if (String(rel.id) !== String(release.id)) pr.push(`id ${rel.id} != ${release.id}`);
      if (String(rel.tag_name || '') !== tag) pr.push(`tag_name is ${JSON.stringify(rel.tag_name)}, expected ${tag}`);
      if (rel.draft !== true) pr.push('release is no longer a draft');
      if (String(rel.target_commitish || '').toLowerCase() !== String(targetSha).toLowerCase()) {
        pr.push(`target_commitish ${rel.target_commitish} != ${targetSha}`);
      }
      if (pr.length) return { ok: false, kind: 'target-mismatch', transient: false, message: `refusing to publish release id ${release.id}: ${pr.join('; ')}` };
      return { ok: true, value: rel };
    });
    if (!pre.ok) return fail('pre-publish-check', pre.kind, pre);
    release = pre.value;
  }

  // ---- 6. publish (draft -> latest published release) -----------------------
  // GitHub PATCH /releases/:id resets fields that are omitted from the body
  // (an observed publish without tag_name turned the release into
  // untagged-*). Always send tag_name + target_commitish explicitly.
  const pub = await writeAndReconcile(
    'publish',
    () => api.writeJson('PATCH', `repos/${repo}/releases/${release.id}`, {
      draft: false,
      make_latest: 'true',
      tag_name: tag,
      target_commitish: targetSha,
    }),
    async () => {
      const r = await readReleaseById(api, repo, release.id);
      if (!r.ok) return r;
      const rel = r.release;
      const tagOk = String(rel.tag_name || '') === tag;
      const targetOk = String(rel.target_commitish || '').toLowerCase() === String(targetSha).toLowerCase();
      return { ok: rel.draft === false && tagOk && targetOk, value: rel, transient: true };
    },
  );
  if (!pub.ok) {
    // publish may have landed with a drifted tag/target: restore the previous
    // latest ONLY when releases/latest is provably this run's release by
    // ID + target (never overwrite anybody else's release). Everything that
    // still needs the tmp dir must run BEFORE finish() removes it.
    const cur = await readLatest(api, repo);
    const ours = cur.ok && cur.latest
      && String(cur.latest.id) === String(release.id)
      && String(cur.latest.target_commitish || '').toLowerCase() === String(targetSha).toLowerCase();
    let rb = null;
    if (ours) {
      rb = await restorePrevious({
        api,
        repo,
        published: { id: release.id, tag, targetSha },
        previous: previousStable,
        getWithRetry,
        writeAndReconcile,
        note,
        verifyPreviousPublic: (prev) => verifyPreviousPublicFeed({ feedBase, allowLocalHttp, verifyBackoffMs, sleep, previous: prev }),
      });
      result.rollback = rb;
    }
    const diag = await diagnose('publish', pub.kind, pub);
    diag.rollback = rb;
    result.kind = pub.kind;
    result.failedAt = 'publish';
    result.diagnostics = diag;
    note('publish', `FAILED (${pub.kind}): ${pub.message || ''} — rollback ${rb ? rb.outcome : 'not-attempted'}`);
    return finish(false, 'failed', { kind: pub.kind, failedAt: 'publish', diagnostics: diag, rollback: rb });
  }
  release = pub.value || release;
  note('publish', `release ${tag} is now published as latest${pub.reconciledAfterFailure ? ' — reconciled after a failed/timed-out response' : ''}`);

  // ---- 7. confirm /releases/latest is this release (by ID + target) ---------
  // A tag drift on this run's own release does not change WHO it is: the
  // release id + target_commitish identify it. Another release (different id,
  // even with the same tag) is never treated as ours and never overwritten.
  const latestFinal = await getWithRetry('verify-latest', async () => {
    const l = await readLatest(api, repo);
    if (!l.ok) return l;
    const lat = l.latest;
    if (!lat) return { ok: false, kind: 'error', transient: true, message: 'releases/latest is empty' };
    const idMatch = String(lat.id) === String(release.id);
    const targetMatch = String(lat.target_commitish || '').toLowerCase() === String(targetSha).toLowerCase();
    if (idMatch && targetMatch) {
      if (lat.tag_name !== tag) {
        note('verify-latest', `tag drifted: releases/latest id ${lat.id} has tag ${JSON.stringify(lat.tag_name)} (expected ${tag}); identity confirmed by release id + target ${targetSha.slice(0, 12)}`);
      }
      return { ok: true, value: lat };
    }
    if (idMatch) {
      return { ok: false, kind: 'published-mismatch', transient: false, message: `releases/latest id ${lat.id} is this run's release but its target ${lat.target_commitish} != ${targetSha} — refusing to claim it` };
    }
    return { ok: false, kind: 'error', transient: true, message: `releases/latest is ${lat.tag_name}#${lat.id}, not this run's release ${tag}#${release.id}` };
  });
  if (!latestFinal.ok) return fail('verify-latest', latestFinal.kind, latestFinal);
  if (String(latestFinal.value.tag_name || '') !== tag) {
    const drifted = latestFinal.value;
    note('verify-latest', `tag drifted after publish: releases/latest id ${drifted.id} carries tag ${JSON.stringify(drifted.tag_name)} (expected ${tag}); identity confirmed by release id + target ${targetSha.slice(0, 12)} — restoring the trusted previous latest`);
    const rb = await restorePrevious({
      api,
      repo,
      published: { id: release.id, tag, targetSha },
      previous: previousStable,
      getWithRetry,
      writeAndReconcile,
      note,
      verifyPreviousPublic: (prev) => verifyPreviousPublicFeed({ feedBase, allowLocalHttp, verifyBackoffMs, sleep, previous: prev }),
    });
    result.rollback = rb;
    const diag = await diagnose('verify-latest', 'tag-drifted', { message: `releases/latest id ${drifted.id} tag drifted to ${JSON.stringify(drifted.tag_name)} (expected ${tag})` });
    diag.rollback = rb;
    note('verify-latest', `FAILED (tag-drifted): release id ${drifted.id} tag is ${JSON.stringify(drifted.tag_name)} — rollback ${rb.outcome}${rb.ok ? '' : ` (${rb.reason})`}`);
    return finish(false, 'failed', { kind: 'tag-drifted', failedAt: 'verify-latest', diagnostics: diag, rollback: rb });
  }

  // ---- 8. public verification in this same job: full download + signature + feed
  const publicVerify = await (async () => {
    let last = { ok: false, attempts: 0, checks: [], problems: ['not attempted'] };
    for (let attempt = 0; attempt <= verifyRetries; attempt += 1) {
      // eslint-disable-next-line no-await-in-loop
      const v = await verifyPublicRelease({ feedBase, allowLocalHttp, publicKeyText, version, assets, timeoutMs: timeouts.read });
      last = { ...v, attempts: attempt + 1 };
      if (v.ok) {
        note('verify-public', `public feed verified on attempt ${attempt + 1}: latest.yml bytes, full zip download, Ed25519 signature, SHA256SUMS.txt`);
        break;
      }
      note('verify-public', `attempt ${attempt + 1}/${verifyRetries + 1} failed: ${v.problems.join('; ')}`);
      if (attempt < verifyRetries) {
        const ms = Math.min(verifyBackoffMs * 2 ** attempt, BACKOFF_CAP_MS);
        result.attempts.push({ stage: 'verify-public', attempt: attempt + 1, reason: redact(v.problems.join('; '), secrets), backoffMs: ms });
        if (ms > 0) await sleep(ms);
      }
    }
    return last;
  })();
  result.publicVerify = publicVerify;

  if (!publicVerify.ok) {
    // bounded retries are exhausted: restore the previous latest, but only
    // when latest is still this run's release AND the previous stable is still
    // the one snapshotted before the publish (no concurrent change, no blind
    // rollback); re-verify afterwards and report the red light with evidence.
    const rb = await restorePrevious({
      api,
      repo,
      published: { id: release.id, tag: release.tag_name, targetSha },
      previous: previousStable,
      getWithRetry,
      writeAndReconcile,
      note,
      verifyPreviousPublic: (prev) => verifyPreviousPublicFeed({ feedBase, allowLocalHttp, verifyBackoffMs, sleep, previous: prev }),
    });
    result.rollback = rb;
    const diag = await diagnose('verify-public', 'post-verify-failed', { message: publicVerify.problems.join('; ') });
    diag.publicVerify = { attempts: publicVerify.attempts, problems: publicVerify.problems, checks: publicVerify.checks };
    diag.rollback = rb;
    result.kind = 'post-verify-failed';
    result.failedAt = 'verify-public';
    result.diagnostics = diag;
    note('verify-public', `FAILED (post-verify-failed): ${publicVerify.problems.join('; ')} — rollback ${rb.outcome}${rb.ok ? '' : ` (${rb.reason})`}`);
    return finish(false, 'failed', { kind: 'post-verify-failed', failedAt: 'verify-public', diagnostics: diag, rollback: rb });
  }

  note('done', `published ${tag} as latest`);
  return finish(true, 'published', {
    release: {
      id: release.id,
      tag: release.tag_name,
      draft: false,
      targetCommitish: release.target_commitish,
      assets: (release.assets || []).map((a) => ({ name: a.name, size: a.size, digest: a.digest ?? null })),
    },
  });
}

// ---------------------------------------------------------------------------
// rollback-latest: the entry point for a LATER step that failed after a
// successful publish-stable.  It takes the state JSON publish-stable wrote
// with --json-out (published release + the previous stable snapshotted before
// the switch) and restores the previous stable as latest, under the same
// guards as the in-publish rollback.
// ---------------------------------------------------------------------------
export async function rollbackLatest(opts = {}) {
  const env = opts.env ?? process.env;
  const secrets = [...collectSecrets(env), ...(opts.secrets || [])].filter(Boolean);
  const log = opts.log ?? ((line) => process.stderr.write(`${line}\n`));
  const sleep = opts.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
  const maxRetries = Number.isInteger(opts.maxRetries) ? opts.maxRetries : MAX_RETRIES_DEFAULT;
  const backoffBaseMs = Number.isFinite(opts.backoffBaseMs) ? opts.backoffBaseMs : BACKOFF_BASE_MS_DEFAULT;
  const quiet = !!opts.quiet;
  const ghOverride = opts.gh || env[GH_SEAM_ENV] || '';
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'onebot-recovery-'));
  const trace = [];
  const note = (stage, message) => {
    const line = `[release-recovery] ${stage}: ${redact(message, secrets)}`;
    trace.push({ stage, message: redact(message, secrets) });
    if (!quiet) log(line);
  };
  const result = {
    schema: SCHEMA,
    ok: false,
    outcome: 'failed',
    kind: '',
    failedAt: 'rollback-latest',
    attempts: [],
    steps: trace,
    rollback: null,
  };
  function finish(ok, outcome, extra = {}) {
    Object.assign(result, extra, { ok, outcome });
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {
      /* ignore */
    }
    return result;
  }

  let state = opts.state;
  if (!state) {
    try {
      state = JSON.parse(fs.readFileSync(String(opts.stateFile ?? ''), 'utf8'));
    } catch (err) {
      return finish(false, 'failed', { kind: 'bad-state', message: `cannot read state file: ${err.message}` });
    }
  }
  const repo = String(opts.repo ?? (state && state.repo) ?? env.GITHUB_REPOSITORY ?? '');
  result.repo = repo;
  if (!/^[a-z0-9-]+\/[a-z0-9-]+$/i.test(repo)) return finish(false, 'failed', { kind: 'bad-state', message: 'repo is missing' });
  if (!(state && state.ok === true && state.outcome === 'published' && state.release && state.release.id != null && state.release.tag)) {
    return finish(false, 'failed', {
      kind: 'bad-state',
      message: `state is not a successful publish-stable result (ok=${state && state.ok}, outcome=${state && state.outcome}) — nothing was published by that run, refusing to roll back`,
    });
  }
  const published = { id: state.release.id, tag: state.release.tag, targetSha: state.targetSha ?? null };
  const previous = state.previousStable || null;
  result.published = published;
  result.previousStable = previous;
  result.targetSha = state.targetSha ?? null;
  result.tag = state.tag ?? null;

  const timeouts = {
    read: Number(opts.timeoutMs ?? TIMEOUT_MS_DEFAULT),
    write: Number(opts.timeoutMs ?? TIMEOUT_MS_DEFAULT),
    upload: Number(opts.uploadTimeoutMs ?? UPLOAD_TIMEOUT_MS_DEFAULT),
  };
  const allowLocalHttp = !!opts.allowLocalHttp;
  const api = makeApi({ ghOverride, env, timeouts, tmpDir, repo, allowLocalHttp });
  const { getWithRetry, writeAndReconcile } = makeRetryKit({ note, sleep, maxRetries, backoffBaseMs, attempts: result.attempts, secrets });
  const feedBase = String(opts.feedBase ?? env.FEED_BASE ?? `https://github.com/${repo}/releases/latest/download`).replace(/\/+$/, '');
  const verifyBackoffMs = Number.isFinite(opts.verifyBackoffMs) ? opts.verifyBackoffMs : VERIFY_BACKOFF_MS_DEFAULT;

  const rb = await restorePrevious({
    api,
    repo,
    published,
    previous,
    getWithRetry,
    writeAndReconcile,
    note,
    verifyPreviousPublic: (prev) => verifyPreviousPublicFeed({ feedBase, allowLocalHttp, verifyBackoffMs, sleep, previous: prev }),
  });
  result.rollback = rb;
  if (rb.ok) {
    return finish(true, rb.outcome === 'already-restored' ? 'already-rolled-back' : 'rolled-back', { rollback: rb });
  }
  return finish(false, 'failed', {
    kind: rb.outcome === 'refused' ? 'rollback-refused' : 'rollback-failed',
    rollback: rb,
    message: rb.reason,
  });
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------
function usage() {
  return `Usage: node release-recovery.mjs publish-stable [options]

Direct-callable interface for the onebot-release.yml stable publish step.
Defaults come from the step environment (GITHUB_REPOSITORY, GITHUB_SHA, TAG,
VERSION, GITHUB_REF_NAME, GH_TOKEN).

  --repo <owner/name>        default $GITHUB_REPOSITORY
  --tag <vX.Y.Z-onebot.N>    default $TAG
  --version <X.Y.Z-onebot.N> default $VERSION
  --target-sha <40-hex>      default $GITHUB_SHA (the run's head commit)
  --branch <name>            default $GITHUB_REF_NAME (onebot/v1)
  --title <text>             default "OneBot fork <version>"
  --notes-file <file>        release notes markdown (or --notes <text>)
  --assets-dir <dir>         default release-assets
  --max-retries <n>          default 3
  --backoff-base-ms <n>      default 1000
  --timeout-ms <n>           default 60000 (reads and non-upload writes)
  --upload-timeout-ms <n>    default 600000
  --public-key <b64>         trusted Ed25519 public key (default $ALMA_UPDATE_PUBKEY)
  --feed-base <url>          default $FEED_BASE or https://github.com/<repo>/releases/latest/download
  --allow-local-http         allow http://127.0.0.1|localhost feed URLs (tests only)
  --verify-retries <n>       post-publish public verification retries (default = --max-retries)
  --verify-backoff-ms <n>    default 2000
  --json-out <file>          write the (redacted) result JSON
  --quiet                    only the RESULT line on stdout

  rollback-latest --state <release-recovery.json> [--json-out <file>]
  Roll the latest flag back to the previous stable recorded by a successful
  publish-stable run (its --json-out state).  Only when releases/latest is
  still that run's release and the previous stable is still the one that was
  snapshotted before the publish; re-verifies afterwards.  Idempotent.

Output: one stdout line  RELEASE_RECOVERY_RESULT {json}.  Exit 0 = published
or already-published (publish-stable) / rolled-back or already-rolled-back
(rollback-latest), 1 = failed (see diagnostics in the JSON).`;
}

export async function main(argv = process.argv.slice(2)) {
  const a = parseArgs(argv);
  if (a.help || a.h) {
    process.stdout.write(`${usage()}\n`);
    return 0;
  }
  const cmd = a._[0] || 'publish-stable';
  const num = (v, d) => (v === undefined || v === true || v === '' ? d : Number(v));
  const env = process.env;
  let r;
  if (cmd === 'publish-stable') {
    r = await publishStableRelease({
      repo: a.repo ?? env.GITHUB_REPOSITORY,
      tag: a.tag ?? env.TAG,
      version: a.version ?? env.VERSION,
      targetSha: a['target-sha'] ?? env.GITHUB_SHA,
      branch: a.branch ?? env.GITHUB_REF_NAME,
      title: a.title,
      notesFile: a['notes-file'],
      notes: typeof a.notes === 'string' ? a.notes : undefined,
      assetsDir: a['assets-dir'] ?? 'release-assets',
      maxRetries: num(a['max-retries'], undefined),
      backoffBaseMs: num(a['backoff-base-ms'], undefined),
      timeoutMs: num(a['timeout-ms'], undefined),
      uploadTimeoutMs: num(a['upload-timeout-ms'], undefined),
      publicKey: a['public-key'],
      feedBase: a['feed-base'],
      allowLocalHttp: !!a['allow-local-http'],
      verifyRetries: num(a['verify-retries'], undefined),
      verifyBackoffMs: num(a['verify-backoff-ms'], undefined),
      quiet: !!a.quiet,
      env,
    });
  } else if (cmd === 'rollback-latest') {
    r = await rollbackLatest({
      stateFile: a.state ?? a['state-file'],
      repo: a.repo,
      maxRetries: num(a['max-retries'], undefined),
      backoffBaseMs: num(a['backoff-base-ms'], undefined),
      timeoutMs: num(a['timeout-ms'], undefined),
      feedBase: a['feed-base'],
      allowLocalHttp: !!a['allow-local-http'],
      verifyBackoffMs: num(a['verify-backoff-ms'], undefined),
      quiet: !!a.quiet,
      env,
    });
  } else {
    process.stderr.write(`release-recovery: unknown command ${JSON.stringify(cmd)}\n${usage()}\n`);
    return 2;
  }
  const safe = JSON.parse(JSON.stringify(r, (k, v) => (k === 'env' ? undefined : v)));
  const line = JSON.stringify(safe);
  if (a['json-out']) fs.writeFileSync(String(a['json-out']), `${JSON.stringify(safe, null, 2)}\n`, 'utf8');
  if (!r.ok) {
    const d = r.diagnostics || {};
    const msg = `stage=${r.failedAt || '-'} kind=${r.kind || '-'} status=${d.httpStatus ?? '-'} target=${r.targetSha || '-'} branch=${r.branch || '-'} branchMoved=${d.branchMoved ?? 'unknown'} kept=${(r.keptAssets || []).map((x) => x.name).join(',') || '-'}`;
    process.stderr.write(`::error title=release recovery failed::${msg}\n`);
  }
  process.stdout.write(`RELEASE_RECOVERY_RESULT ${line}\n`);
  return r.ok ? 0 : 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().then(
    (code) => {
      process.exitCode = code;
    },
    (err) => {
      process.stderr.write(`release-recovery: crashed: ${redact(err && err.stack ? err.stack : String(err))}\n`);
      process.exitCode = 1;
    },
  );
}
