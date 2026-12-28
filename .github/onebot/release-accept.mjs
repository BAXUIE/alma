#!/usr/bin/env node
// Post-release acceptance for the OneBot fork's latest feed (read-only).
//
// Runs after .github/workflows/onebot-release.yml completes (workflow_run
// completed) or on an explicit read-only workflow_dispatch re-check of one
// completed run.  It answers one question with evidence, not with "latest
// looks fine":
//
//   "Did THIS run publish the signed release it was supposed to publish, and
//    does the public latest feed serve exactly those bytes?"
//
// Order of proof
//   1. the run is a completed run of the publishing workflow in this
//      repository (repository + head repository == BAXUIE/alma), on the
//      trusted default branch (onebot/v1), triggered by schedule or an
//      explicit workflow_dispatch.  Anything else is refused before reading
//      anything it produced;
//   2. the run conclusion is classified: failure / cancelled / skipped /
//      success.  Only a successful run can be accepted; failure and cancelled
//      are a red light with the failed jobs named;
//   3. the run's own machine-readable evidence artifact
//      release-evidence-<run_id>-<run_attempt> (evidence.json) is required and
//      strictly validated: schemaVersion=1, runId (string), runAttempt
//      (number), headSha, upstreamTag, upstreamSha, version (without v),
//      channel, decision (published|dedup|candidate|draft|active), reason.
//      Missing or malformed evidence is refused;
//   4. the expected release is pinned to THIS run, never to "whatever latest
//      is": the published release whose target commitish is the run head,
//      whose version is the series-patched version of the upstream tag in its
//      notes, whose notes name that upstream tag AND its peeled sha (re-checked
//      with git ls-remote against yetone/alma), and — when evidence exists —
//      the exact version / upstreamTag / upstreamSha it records;
//   5. the public latest feed is fetched over HTTPS the way an installed app
//      reads it: /releases/latest/download/latest.yml must redirect (302) to
//      /releases/download/v<version>/latest.yml (no downgrade to HTTP), the
//      served bytes must equal the release's SHA256SUMS.txt entry, and the
//      feed must name exactly the expected version and the single Windows zip;
//   6. the zip named by the feed is downloaded over HTTPS (redirect checked
//      too): its length equals the feed size, its SHA-256 equals the release's
//      SHA256SUMS.txt entry, its SHA-512 equals the feed's sha512, and the
//      feed's Ed25519 signature verifies over the raw SHA-512 digest with the
//      TRUSTED repository variable ALMA_UPDATE_PUBKEY — never with the key
//      that ships inside the package;
//   7. the package is opened as data (nothing is executed): one top-level
//      Alma/ directory, the required app files, app-update.yml naming this
//      feed / product / source / the trusted key, alma-server/VERSION and
//      server.mjs carrying the expected version, the OneBot markers in the Go
//      bridge and the Node bundle, and the -onebot.N version suffix;
//   8. /releases/latest is this run's release: tag v<version>, not draft and
//      not prerelease, with exactly the three expected assets.
//
// decision=dedup additionally requires that /releases/latest serves the
// version the evidence says is already published (and its notes name the
// upstream).  decision=candidate|draft|active means nothing was published:
// the verdict is SKIPPED (green, with the reason) — never "success".
//
// This script never writes to the repository, never signs or publishes, never
// touches a signing key, and never runs the downloaded package.
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';

const REPO = 'BAXUIE/alma';
const UPSTREAM_REPO = 'yetone/alma';
const WORKFLOW_PATH = '.github/workflows/onebot-release.yml';
const DEFAULT_BRANCH = 'onebot/v1';
const PUBKEY_ENV = 'ALMA_UPDATE_PUBKEY';
const FEED_PRODUCT = 'alma-native-onebot';
const FEED_SOURCE = 'fork';
const FEED_NAME = 'latest.yml';
const ZIP_TOP = 'Alma';
const APP_UPDATE_YML = 'app-update.yml';
const ARTIFACT_PREFIX = 'alma';
const EVIDENCE_SCHEMA = 1;
const EVIDENCE_DECISIONS = ['published', 'dedup', 'candidate', 'draft', 'active'];
// Static OneBot evidence the package must carry: the Go OneBot bridge routes
// (server-go/internal/onebot) and the OneBot channel platform in the Node
// bundle (channel platform list).  These are compiled into the shipped
// binaries, so a package without them is not the OneBot fork.
const ONEBOT_MARKERS = [
  { file: 'alma-server/go/alma-server.exe', text: '/api/onebot/status', label: 'OneBot bridge HTTP route' },
  { file: 'alma-server/go/alma-server.exe', text: 'onebot-media', label: 'OneBot media route' },
  { file: 'alma-server/lib/server.mjs', text: '"onebot"', label: 'OneBot channel platform' },
];
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const REQUIRED_FILES = [
  'Alma.exe',
  APP_UPDATE_YML,
  'alma-screen.exe',
  'alma-server/VERSION',
  'alma-server/runtime/alma-server.exe',
  'alma-server/lib/server.mjs',
  'alma-server/go/alma-server.exe',
  'alma-server/resources/web/index.html',
];

class Refusal extends Error {}
function refuse(message) {
  throw new Refusal(message);
}

// ---------------------------------------------------------------------------
// arguments / small helpers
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

function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}
function sha512Digest(data) {
  return crypto.createHash('sha512').update(data).digest();
}
function parsePublicKey(text) {
  const t = String(text ?? '').trim();
  if (t === '') refuse('the trusted public key is empty (repository variable ALMA_UPDATE_PUBKEY is not set)');
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(t) || t.length % 4 !== 0) refuse('the trusted public key is not base64');
  const raw = Buffer.from(t, 'base64');
  if (raw.length !== 32 || raw.toString('base64') !== t) refuse('the trusted public key is not a 32-byte Ed25519 key');
  return {
    text: t,
    raw,
    keyObject: crypto.createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
      format: 'der',
      type: 'spki',
    }),
  };
}
function verifyEd25519(keyObject, digest, signatureB64) {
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

/** nupdate.ParseFeed subset: top-level scalars and the files: list. */
function parseFeed(text) {
  const lines = String(text).replace(/\r\n?/g, '\n').split('\n');
  const feed = { version: '', product: '', files: [], path: '', sha512: '', releaseDate: '' };
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const t = line.trim();
    if (t === '' || t.startsWith('#')) continue;
    if (line[0] === ' ' || line[0] === '\t' || line[0] === '-') refuse(`feed line ${i + 1}: unexpected indentation`);
    const colon = line.indexOf(':');
    if (colon < 0) refuse(`feed line ${i + 1}: no key`);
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
        if (cur === null) refuse(`feed line ${i + 1}: files entry outside a list item`);
        const c = body.indexOf(':');
        if (c < 0) refuse(`feed line ${i + 1}: no key`);
        const k = body.slice(0, c).trim();
        const v = unquote(body.slice(c + 1));
        if (k === 'url') cur.url = v;
        else if (k === 'sha512') cur.sha512 = v;
        else if (k === 'signature') cur.signature = v;
        else if (k === 'size') {
          if (!/^\d+$/.test(v)) refuse(`feed line ${i + 1}: bad size`);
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

function parseAppUpdateYaml(text) {
  const out = { provider: '', url: '', channel: '', product: '', source: '', publicKey: '' };
  for (const raw of String(text).replace(/\r\n?/g, '\n').split('\n')) {
    const line = raw.trim();
    if (line === '' || line.startsWith('#')) continue;
    const colon = line.indexOf(':');
    if (colon < 0) continue;
    const key = line.slice(0, colon).trim();
    const v = unquote(line.slice(colon + 1));
    if (key in out) out[key] = v;
  }
  return out;
}

// ---- zip reading (central directory, inflate, CRC-32) ---------------------
const CRC_TABLE = (() => {
  const t = new Int32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[i] = c;
  }
  return t;
})();
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function zipDirectory(file) {
  const buf = fs.readFileSync(file);
  let eocd = -1;
  const floor = Math.max(0, buf.length - 0x10000 - 22);
  for (let i = buf.length - 22; i >= floor; i -= 1) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) refuse(`${file} has no zip end-of-central-directory record`);
  const count = buf.readUInt16LE(eocd + 10);
  const size = buf.readUInt32LE(eocd + 12);
  const start = buf.readUInt32LE(eocd + 16);
  if (start + size > buf.length) refuse(`${file}: central directory is outside the file`);
  const entries = [];
  let p = start;
  for (let i = 0; i < count; i += 1) {
    if (buf.readUInt32LE(p) !== 0x02014b50) refuse(`${file}: bad central directory entry ${i}`);
    const method = buf.readUInt16LE(p + 10);
    const crc = buf.readUInt32LE(p + 16);
    const compSize = buf.readUInt32LE(p + 20);
    const sizeUncomp = buf.readUInt32LE(p + 24);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const localAt = buf.readUInt32LE(p + 42);
    const name = buf.subarray(p + 46, p + 46 + nameLen).toString('utf8');
    entries.push({ name, method, crc, compSize, sizeUncomp, localAt });
    p += 46 + nameLen + extraLen + commentLen;
  }
  return { buf, entries };
}
function zipRead(dir, entry) {
  const { buf } = dir;
  const localNameLen = buf.readUInt16LE(entry.localAt + 26);
  const localExtraLen = buf.readUInt16LE(entry.localAt + 28);
  const dataAt = entry.localAt + 30 + localNameLen + localExtraLen;
  const body = buf.subarray(dataAt, dataAt + entry.compSize);
  let out;
  if (entry.method === 0) out = body;
  else if (entry.method === 8) out = zlib.inflateRawSync(body);
  else refuse(`zip entry ${entry.name}: unsupported compression method ${entry.method}`);
  if (out.length !== entry.sizeUncomp) refuse(`zip entry ${entry.name}: size ${out.length} != ${entry.sizeUncomp}`);
  if (crc32(out) !== entry.crc) refuse(`zip entry ${entry.name}: CRC mismatch`);
  return out;
}

// ---------------------------------------------------------------------------
// HTTPS: redirects owned by us, no downgrade, localhost allowed only when the
// test hook --allow-local-http is passed
// ---------------------------------------------------------------------------
function transportFor(url, allowLocal) {
  const u = new URL(url);
  if (u.protocol === 'https:') return https;
  if (allowLocal && u.protocol === 'http:' && (u.hostname === '127.0.0.1' || u.hostname === 'localhost')) return http;
  refuse(`refusing non-HTTPS URL ${url}`);
}

function httpGetOnce(url, allowLocal, { maxBytes = 1 << 20 } = {}) {
  const lib = transportFor(url, allowLocal);
  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (fn, v) => {
      if (settled) return;
      settled = true;
      fn(v);
    };
    const req = lib.get(url, { headers: { 'User-Agent': 'alma-release-acceptance' } }, (res) => {
      const chunks = [];
      let n = 0;
      res.on('data', (c) => {
        n += c.length;
        if (n > maxBytes) {
          req.destroy();
          done(reject, new Refusal(`response from ${url} is larger than ${maxBytes} bytes`));
          return;
        }
        chunks.push(c);
      });
      res.on('end', () => done(resolve, { status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
      res.on('error', (e) => done(reject, e));
    });
    req.on('error', (e) => done(reject, e));
  });
}

async function httpGetChain(startUrl, { maxRedirects = 8, maxBytes = 1 << 20, allowLocal = false } = {}) {
  const chain = [];
  let url = startUrl;
  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const r = await httpGetOnce(url, allowLocal, { maxBytes });
    chain.push({ url, status: r.status, location: r.headers.location ?? '' });
    if (r.status >= 300 && r.status < 400 && r.headers.location) {
      const next = new URL(r.headers.location, url).toString();
      if (url.startsWith('https://') && !next.startsWith('https://')) refuse(`redirect downgrades to a non-HTTPS URL: ${next}`);
      url = next;
      continue;
    }
    return { url, status: r.status, body: r.body, chain };
  }
  refuse(`too many redirects from ${startUrl}`);
}

async function httpDownloadToFile(startUrl, file, { maxRedirects = 8, allowLocal = false } = {}) {
  const chain = [];
  let url = startUrl;
  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const lib = transportFor(url, allowLocal);
    const res = await new Promise((resolve, reject) => {
      const req = lib.get(url, { headers: { 'User-Agent': 'alma-release-acceptance' } }, (r) => resolve({ r, req }));
      req.on('error', reject);
    });
    chain.push({ url, status: res.r.statusCode, location: res.r.headers.location ?? '' });
    if (res.r.statusCode >= 300 && res.r.statusCode < 400 && res.r.headers.location) {
      res.r.resume();
      const next = new URL(res.r.headers.location, url).toString();
      if (url.startsWith('https://') && !next.startsWith('https://')) refuse(`redirect downgrades to a non-HTTPS URL: ${next}`);
      url = next;
      continue;
    }
    if (res.r.statusCode !== 200) {
      res.r.resume();
      refuse(`download ${url} answered HTTP ${res.r.statusCode}`);
    }
    const declared = res.r.headers['content-length'] ? Number(res.r.headers['content-length']) : -1;
    let got = 0;
    await new Promise((resolve, reject) => {
      const out = fs.createWriteStream(file);
      res.r.on('data', (c) => {
        got += c.length;
      });
      res.r.on('error', reject);
      out.on('error', reject);
      out.on('finish', resolve);
      res.r.pipe(out);
    });
    return { bytes: got, declared, chain };
  }
  refuse(`too many redirects from ${startUrl}`);
}

// Test seam: RELEASE_ACCEPT_GH / RELEASE_ACCEPT_GIT may point to a Node
// script that stands in for the real `gh` / `git` (the offline positive and
// negative tests use it).  In Actions the variables are unset.
function toolExec(tool, args, opts = {}) {
  const override = process.env[`RELEASE_ACCEPT_${tool.toUpperCase()}`];
  if (override) return execFileSync(process.execPath, [override, ...args], opts);
  return execFileSync(tool, args, opts);
}
function ghJson(args) {
  const out = toolExec('gh', args, { env: { ...process.env }, encoding: 'utf8', maxBuffer: 1 << 28 });
  try {
    return JSON.parse(out);
  } catch (err) {
    refuse(`gh ${args.join(' ')} did not return JSON: ${err.message}`);
  }
}
function ghText(args) {
  return toolExec('gh', args, { env: { ...process.env }, encoding: 'utf8', maxBuffer: 1 << 28 }).trim();
}

// ---------------------------------------------------------------------------
// verdict bookkeeping
// ---------------------------------------------------------------------------
const ctx = {
  state: 'running',
  reason: '',
  run: null,
  evidence: null,
  expected: null,
  checks: [],
};
function pass(name, detail = '') {
  ctx.checks.push({ name, ok: true, detail });
  console.log(`  [PASS] ${name}${detail ? ` — ${detail}` : ''}`);
}
function bad(name, detail = '') {
  ctx.checks.push({ name, ok: false, detail });
  console.log(`  [FAIL] ${name}${detail ? ` — ${detail}` : ''}`);
}
function group(title) {
  console.log(`\n== ${title} ==`);
}

function validateEvidence(ev, run) {
  const p = [];
  if (ev === null || typeof ev !== 'object' || Array.isArray(ev)) return ['evidence.json is not a JSON object'];
  if (ev.schemaVersion !== EVIDENCE_SCHEMA) p.push(`schemaVersion is ${JSON.stringify(ev.schemaVersion)}, expected ${EVIDENCE_SCHEMA} (number)`);
  if (typeof ev.runId !== 'string') p.push(`runId must be a string, got ${typeof ev.runId}`);
  else if (ev.runId !== String(run.id)) p.push(`runId is ${JSON.stringify(ev.runId)}, expected this run ${run.id}`);
  if (typeof ev.runAttempt !== 'number' || !Number.isInteger(ev.runAttempt) || ev.runAttempt < 1) p.push(`runAttempt must be a number, got ${JSON.stringify(ev.runAttempt)}`);
  else if (ev.runAttempt !== run.run_attempt) p.push(`runAttempt is ${ev.runAttempt}, expected this attempt ${run.run_attempt}`);
  if (typeof ev.headSha !== 'string' || !/^[0-9a-f]{40}$/.test(ev.headSha)) p.push(`headSha must be a 40-hex sha, got ${JSON.stringify(ev.headSha)}`);
  else if (ev.headSha !== run.head_sha) p.push(`headSha ${ev.headSha.slice(0, 12)} is not this run head ${run.head_sha.slice(0, 12)}`);
  if (typeof ev.upstreamTag !== 'string' || !/^v[0-9]+\.[0-9]+\.[0-9]+$/.test(ev.upstreamTag)) p.push(`upstreamTag must be a stable vX.Y.Z tag, got ${JSON.stringify(ev.upstreamTag)}`);
  if (typeof ev.upstreamSha !== 'string' || !/^[0-9a-f]{40}$/.test(ev.upstreamSha)) p.push(`upstreamSha must be a 40-hex sha, got ${JSON.stringify(ev.upstreamSha)}`);
  if (typeof ev.version !== 'string' || ev.version === '') p.push('version must be a non-empty string');
  else {
    if (ev.version.startsWith('v')) p.push(`version ${JSON.stringify(ev.version)} must not carry a leading v`);
    if (!/^[0-9]+\.[0-9]+\.[0-9]+-onebot\.[0-9]+$/.test(ev.version)) p.push(`version ${JSON.stringify(ev.version)} is not X.Y.Z-onebot.N`);
    if (typeof ev.upstreamTag === 'string' && ev.upstreamTag.startsWith('v')) {
      const base = ev.upstreamTag.slice(1);
      if (ev.version.startsWith(`${base}-onebot.`)) {
        // ok: version derives from upstreamTag
      } else if (/^[0-9]+\.[0-9]+\.[0-9]+-onebot\.[0-9]+$/.test(ev.version)) {
        p.push(`version ${ev.version} does not derive from upstreamTag ${ev.upstreamTag}`);
      }
    }
  }
  if (typeof ev.channel !== 'string' || !['stable', 'draft', 'candidate'].includes(ev.channel)) p.push(`channel must be stable|draft|candidate, got ${JSON.stringify(ev.channel)}`);
  if (typeof ev.decision !== 'string' || !EVIDENCE_DECISIONS.includes(ev.decision)) p.push(`decision must be one of ${EVIDENCE_DECISIONS.join('|')}, got ${JSON.stringify(ev.decision)}`);
  else {
    const wantChannel = { published: 'stable', dedup: 'stable', candidate: 'candidate', draft: 'draft', active: 'stable' }[ev.decision];
    if (wantChannel && ev.channel !== wantChannel) p.push(`decision ${ev.decision} belongs to channel ${wantChannel}, evidence says channel ${JSON.stringify(ev.channel)}`);
  }
  if (typeof ev.reason !== 'string' || ev.reason.trim() === '') p.push('reason must be a non-empty string');
  return p;
}

/** Resolve a tag on the official upstream repository (read-only ls-remote). */
function lsRemoteTag(tag) {
  let out = '';
  try {
    out = toolExec('git', ['ls-remote', `https://github.com/${UPSTREAM_REPO}.git`, `refs/tags/${tag}`, `refs/tags/${tag}^{}`], {
      env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
      encoding: 'utf8',
    });
  } catch (err) {
    return { ok: false, error: String(err.stderr || err.message).trim() };
  }
  const lines = out.trim().split(/\r?\n/).filter(Boolean);
  const peeled = lines.find((l) => l.endsWith(`refs/tags/${tag}^{}`));
  const direct = lines.find((l) => l.endsWith(`refs/tags/${tag}`));
  return { ok: true, sha: (peeled || direct || '').split(/\s+/)[0] || '' };
}

function findFiles(dir) {
  const out = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...findFiles(p));
    else out.push(p);
  }
  return out;
}

// ---------------------------------------------------------------------------
// main flow
// ---------------------------------------------------------------------------
async function main() {
  const argv = parseArgs(process.argv.slice(2));
  // Offline contract check of a release evidence.json against ONE run identity
  // (no network, no gh, no verdict): the exact validateEvidence() the
  // acceptance flow uses, exposed so integration tests can feed evidence the
  // release workflow really generated:
  //   node release-accept.mjs --validate-evidence <evidence.json> \
  //        --run <run_id> --run-attempt <n> --head-sha <sha>
  // Prints {"valid":bool,"problems":[...]}; exit 0 valid, 1 invalid.
  if (typeof argv['validate-evidence'] === 'string') {
    const file = String(argv['validate-evidence']);
    const runIdN = Number(argv.run);
    const attemptN = Number(argv['run-attempt']);
    const run = {
      id: Number.isInteger(runIdN) ? runIdN : -1,
      run_attempt: Number.isInteger(attemptN) ? attemptN : -1,
      head_sha: String(argv['head-sha'] ?? ''),
    };
    let ev = null;
    let parseError = '';
    try {
      ev = JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch (err) {
      parseError = `evidence.json is not valid JSON: ${err.message}`;
    }
    const problems = parseError ? [parseError] : validateEvidence(ev, run);
    process.stdout.write(`${JSON.stringify({ valid: problems.length === 0, problems })}\n`);
    return problems.length === 0 ? 0 : 1;
  }
  const repo = String(argv.repo ?? REPO);
  const defaultBranch = String(argv['default-branch'] ?? DEFAULT_BRANCH);
  const workflowPath = String(argv.workflow ?? WORKFLOW_PATH);
  const allowLocal = argv['allow-local-http'] === true;
  const webBase = String(argv['web-base'] ?? 'https://github.com').replace(/\/+$/, '');
  const apiBase = String(argv['api-base'] ?? 'https://api.github.com').replace(/\/+$/, '');
  const workDir = path.resolve(String(argv['work-dir'] ?? fs.mkdtempSync(path.join(os.tmpdir(), 'release-accept-'))));
  const summaryFile = typeof argv['step-summary'] === 'string' ? argv['step-summary'] : '';
  const jsonOut = typeof argv['json-out'] === 'string' ? argv['json-out'] : '';

  fs.mkdirSync(workDir, { recursive: true });
  console.log('## OneBot fork · post-release acceptance (read-only)');
  console.log(`repository=${repo} workflow=${workflowPath} trusted-branch=${defaultBranch} at=${new Date().toISOString()}`);

  try {
    // ---- 1. the trusted completed run ------------------------------------
    group('Trusted completed run');
    if (!argv.trusted || argv.trusted === true) refuse('--trusted <run.json> is required (the completed run to accept, fetched read-only)');
    let run;
    try {
      run = JSON.parse(fs.readFileSync(String(argv.trusted), 'utf8'));
    } catch (err) {
      ctx.state = 'invalid';
      refuse(`cannot read the run payload ${argv.trusted}: ${err.message}`);
    }
    const problems = [];
    if (String(run.repository?.full_name ?? '') !== repo) problems.push(`repository is ${JSON.stringify(run.repository?.full_name ?? null)} — not ${repo}`);
    if (String(run.head_repository?.full_name ?? '') !== repo) problems.push(`head repository is ${JSON.stringify(run.head_repository?.full_name ?? null)} — not ${repo}`);
    if (run.path !== workflowPath) problems.push(`workflow path is ${JSON.stringify(run.path ?? null)} — not ${workflowPath}`);
    if (String(run.head_branch ?? '') !== defaultBranch) problems.push(`head branch is ${JSON.stringify(run.head_branch ?? null)} — not the trusted default branch ${defaultBranch}`);
    if (!['schedule', 'workflow_dispatch'].includes(String(run.event))) problems.push(`event is ${JSON.stringify(run.event ?? null)} — only schedule / workflow_dispatch runs are accepted`);
    if (run.status !== 'completed') problems.push(`run status is ${JSON.stringify(run.status ?? null)} — only a completed run can be accepted`);
    if (!Number.isInteger(run.id)) problems.push('run id is missing');
    if (!Number.isInteger(run.run_attempt) || run.run_attempt < 1) problems.push(`run_attempt is ${JSON.stringify(run.run_attempt ?? null)}`);
    if (!/^[0-9a-f]{40}$/.test(String(run.head_sha ?? ''))) problems.push(`head_sha is ${JSON.stringify(run.head_sha ?? null)}`);
    if (typeof argv.run === 'string' && argv.run !== '' && argv.run !== String(run.id)) problems.push(`--run ${argv.run} is not the run in the payload (${run.id})`);
    if (problems.length) {
      ctx.state = 'invalid';
      for (const p of problems) bad('trusted run', p);
      refuse(`not a trusted completed release-workflow run:\n - ${problems.join('\n - ')}`);
    }
    pass('trusted run', `#${run.id} · ${run.event} · ${run.head_branch} · ${run.head_sha.slice(0, 12)} · conclusion ${run.conclusion}`);
    ctx.run = {
      id: run.id,
      attempt: run.run_attempt,
      head_sha: run.head_sha,
      event: run.event,
      conclusion: run.conclusion,
      url: run.html_url || `https://github.com/${repo}/actions/runs/${run.id}`,
      name: run.name || '',
    };

    // ---- 2. classify the conclusion --------------------------------------
    group('Run conclusion');
    const conclusion = String(run.conclusion || '');
    if (conclusion === 'success') {
      pass('run conclusion', 'success');
    } else if (conclusion === 'cancelled') {
      bad('run conclusion', 'cancelled — the release run was cancelled; nothing is accepted as published');
      ctx.state = 'cancelled';
      ctx.reason = 'the release workflow run was cancelled — no acceptance was performed and nothing is accepted as published';
      refuse(ctx.reason);
    } else if (conclusion === 'skipped') {
      pass('run conclusion', 'skipped');
      ctx.state = 'skipped';
      ctx.reason = 'the release workflow run was skipped (conclusion=skipped) — nothing was built or published';
      return 0;
    } else {
      let failed = [];
      try {
        const jobs = ghJson(['api', `repos/${repo}/actions/runs/${run.id}/jobs?per_page=100`]);
        failed = (jobs.jobs || [])
          .filter((j) => !['success', 'skipped', 'neutral'].includes(String(j.conclusion)))
          .map((j) => `${j.name} (${j.conclusion})`);
      } catch {
        /* the conclusion alone is enough for the red light */
      }
      bad('run conclusion', `${conclusion}${failed.length ? ' — failed job(s): ' + failed.join('; ') : ''}`);
      ctx.state = 'failure';
      let latestNow = '';
      try {
        const l = ghJson(['api', `repos/${repo}/releases/latest`]);
        latestNow = l && l.tag_name
          ? `; current releases/latest is ${l.tag_name}#${l.id} — the previous release is NOT assumed to still be latest`
          : '; releases/latest is empty — the previous release is NOT assumed to still be latest';
      } catch {
        latestNow = '; releases/latest could not be read — the previous release is NOT assumed to still be latest';
      }
      ctx.reason = `the release workflow run concluded ${conclusion}${failed.length ? ' — failed job(s): ' + failed.join('; ') : ''}; nothing published by this run is accepted${latestNow}`;
      refuse(ctx.reason);
    }

    // ---- 3. the run's own machine-readable evidence -----------------------
    group('Run evidence · release-evidence-<run_id>-<run_attempt>');
    const evidenceName = `release-evidence-${run.id}-${run.run_attempt}`;
    let arts;
    try {
      arts = ghJson(['api', `repos/${repo}/actions/runs/${run.id}/artifacts?per_page=100`]);
    } catch (err) {
      bad('evidence artifact', `cannot list the run's artifacts: ${err.message}`);
      refuse(`cannot list artifacts of run ${run.id}: ${err.message}`);
    }
    const hit = (arts.artifacts || []).find((a) => a && a.name === evidenceName);
    if (!hit) {
      bad('evidence artifact', `${evidenceName} is missing — the release evidence contract is required; refusing`);
      refuse(`missing artifact ${evidenceName} — the release evidence contract is required; refusing to accept without it`);
    }
    if (hit.expired === true) {
      bad('evidence artifact', `${evidenceName} has expired — the release evidence contract is required; refusing`);
      refuse(`artifact ${evidenceName} has expired — the release evidence contract is required; refusing`);
    }
    const evDir = path.join(workDir, 'evidence');
    fs.rmSync(evDir, { recursive: true, force: true });
    fs.mkdirSync(evDir, { recursive: true });
    try {
      toolExec('gh', ['run', 'download', String(run.id), '--repo', repo, '--name', evidenceName, '--dir', evDir], {
        env: { ...process.env },
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (err) {
      bad('evidence artifact', `cannot download ${evidenceName}: ${String(err.stderr || err.message).trim()}`);
      refuse(`cannot download artifact ${evidenceName}: ${String(err.stderr || err.message).trim()}`);
    }
    const evFiles = findFiles(evDir);
    if (evFiles.length !== 1 || path.basename(evFiles[0]) !== 'evidence.json') {
      bad('evidence artifact', `artifact ${evidenceName} must hold exactly evidence.json; found: ${evFiles.map((f) => path.relative(evDir, f)).join(', ') || '(empty)'}`);
      refuse(`artifact ${evidenceName} does not hold exactly evidence.json`);
    }
    let ev;
    try {
      ev = JSON.parse(fs.readFileSync(evFiles[0], 'utf8'));
    } catch (err) {
      bad('evidence.json', `not valid JSON: ${err.message}`);
      refuse(`evidence.json is not valid JSON: ${err.message}`);
    }
    const evProblems = validateEvidence(ev, run);
    if (evProblems.length) {
      bad('evidence contract', evProblems.join('; '));
      refuse(`evidence.json is invalid: ${evProblems.join('; ')}`);
    }
    pass('evidence contract', `schemaVersion=${ev.schemaVersion} runId=${ev.runId} runAttempt=${ev.runAttempt} decision=${ev.decision} version=${ev.version} upstream=${ev.upstreamTag}@${ev.upstreamSha.slice(0, 12)}`);
    ctx.evidence = {
      artifact: evidenceName,
      decision: ev.decision,
      version: ev.version,
      upstreamTag: ev.upstreamTag,
      upstreamSha: ev.upstreamSha,
      channel: ev.channel,
      reason: ev.reason,
    };
    console.log(`  evidence decision=${ev.decision} channel=${ev.channel} reason=${ev.reason}`);

    if (ev.decision === 'candidate' || ev.decision === 'draft' || ev.decision === 'active') {
      ctx.state = 'skipped';
      ctx.reason =
        ev.decision === 'candidate'
          ? 'decision=candidate — an unsigned candidate was built; nothing was published, so there is no public release to accept'
          : ev.decision === 'draft'
            ? 'decision=draft — a signed DRAFT release only; it is not published as latest, so there is no public feed to accept'
            : 'decision=active — a staggered catch-up skipped because the slot was still active; this run is not a publish';
      return 0;
    }

    if (ev.decision === 'dedup') {
      // Nothing new was published by this run: the evidence says the version
      // is already out.  Acceptance then proves that the public latest really
      // serves that exact version and names its upstream — the pinned
      // version, not "whatever latest says".
      group('Dedup · latest still serves the version this run proved already published');
      const wantTag = `v${ev.version}`;
      const latestResp = await httpGetChain(`${apiBase}/repos/${repo}/releases/latest`, { allowLocal, maxBytes: 4 << 20 });
      if (latestResp.status !== 200) {
        bad('public releases/latest', `HTTP ${latestResp.status}`);
        refuse(`public releases/latest answered HTTP ${latestResp.status}`);
      }
      let latest;
      try {
        latest = JSON.parse(latestResp.body.toString('utf8'));
      } catch (err) {
        bad('public releases/latest', `not JSON: ${err.message}`);
        refuse('public releases/latest is not JSON');
      }
      if (latest.tag_name !== wantTag) {
        bad(`latest release tag is ${wantTag}`, `latest is ${latest.tag_name}`);
        refuse(`dedup: releases/latest is ${latest.tag_name}, expected the already-published ${wantTag}`);
      }
      pass(`latest release tag is ${wantTag}`, `published ${latest.published_at}`);
      if (latest.draft === true || latest.prerelease === true) {
        bad('latest release is published', `draft=${latest.draft} prerelease=${latest.prerelease}`);
        refuse('dedup: releases/latest is a draft or prerelease');
      }
      pass('latest release is published', 'not draft, not prerelease');
      const upstreamLine = `Built on official upstream \`${ev.upstreamTag}\` (\`${ev.upstreamSha}\`)`;
      if (!String(latest.body || '').includes(upstreamLine)) {
        bad('release notes name the upstream', `expected "${upstreamLine}" in the release notes`);
        refuse('dedup: the latest release notes do not name the evidence upstream');
      }
      pass('release notes name the upstream', `${ev.upstreamTag} = ${ev.upstreamSha.slice(0, 12)}`);
      const ls = lsRemoteTag(ev.upstreamTag);
      if (!ls.ok) {
        bad('upstream tag resolves to the sha', `git ls-remote failed: ${ls.error}`);
        refuse('cannot resolve the upstream tag with git ls-remote');
      }
      if (ls.sha !== ev.upstreamSha) {
        bad('upstream tag resolves to the sha', `official ${ev.upstreamTag} resolves to ${ls.sha || '(nothing)'}, evidence says ${ev.upstreamSha}`);
        refuse('dedup: the upstream tag no longer resolves to the evidence sha');
      }
      pass('upstream tag resolves to the sha', `official ${ev.upstreamTag} = ${ls.sha.slice(0, 12)}`);
      ctx.expected = { version: ev.version, tag: wantTag, upstreamTag: ev.upstreamTag, upstreamSha: ev.upstreamSha };
      ctx.state = 'skipped';
      ctx.reason = `decision=dedup — ${wantTag} was already published; the public latest still serves it and its notes name upstream ${ev.upstreamTag} = ${ev.upstreamSha}`;
      return 0;
    }

    // ---- 4. pin the expected release to THIS run --------------------------
    group('Expected release for this run (not "whatever latest is")');
    if (!/^[0-9a-f]{40}$/.test(String(run.head_sha))) refuse('run head_sha is not a commit sha');
    let allReleases;
    try {
      allReleases = ghJson(['api', `repos/${repo}/releases?per_page=100`]);
    } catch (err) {
      refuse(`cannot list releases: ${err.message}`);
    }
    const headReleases = (Array.isArray(allReleases) ? allReleases : []).filter(
      (r) => r && r.draft !== true && String(r.target_commitish || '') === run.head_sha,
    );
    if (headReleases.length === 0) {
      bad('expected release for this run', `no published release targets the run head ${run.head_sha.slice(0, 12)} — cannot pin this run's expected version`);
      refuse(`no published release targets the run head ${run.head_sha.slice(0, 12)}`);
    }
    let rel = headReleases.find((r) => r.tag_name === `v${ev.version}`) || null;
    if (headReleases.length > 1 && rel === null) {
      bad('expected release for this run', `several published releases target ${run.head_sha.slice(0, 12)} (${headReleases.map((r) => r.tag_name).join(', ')}), none is v${ev.version}`);
      refuse('ambiguous expected release for this run');
    }
    if (rel === null) rel = headReleases[0];
    if (rel.tag_name !== `v${ev.version}`) {
      bad('expected release version', `the release for this run head is ${rel.tag_name}, evidence says version ${ev.version}`);
      refuse(`release ${rel.tag_name} does not match evidence version ${ev.version}`);
    }
    pass('expected release for this run', `${rel.tag_name} targets run head ${run.head_sha.slice(0, 12)}`);
    const expectedVersion = ev.version;
    const expectedTag = rel.tag_name;

    const fullRelease = ghJson(['api', `repos/${repo}/releases/tags/${encodeURIComponent(expectedTag)}`]);
    const body = String(fullRelease.body || '');
    const built = /Built on official upstream `([^`]+)` \(`([0-9a-f]{40})`\)/.exec(body);
    if (!built) {
      bad('release notes upstream', 'the release notes carry no "Built on official upstream `<tag>` (`<sha>`)"');
      refuse('release notes do not name the upstream tag and sha');
    }
    const expectedUpstreamTag = built[1];
    const expectedUpstreamSha = built[2];
    pass('release notes upstream', `${expectedUpstreamTag} = ${expectedUpstreamSha.slice(0, 12)}`);
    if (expectedUpstreamTag !== ev.upstreamTag || expectedUpstreamSha !== ev.upstreamSha) {
      bad('upstream agrees with evidence', `release notes say ${expectedUpstreamTag}@${expectedUpstreamSha.slice(0, 12)}, evidence says ${ev.upstreamTag}@${ev.upstreamSha.slice(0, 12)}`);
      refuse('release notes upstream differs from evidence');
    }
    pass('upstream agrees with evidence', `${ev.upstreamTag} = ${ev.upstreamSha.slice(0, 12)}`);
    // the upstream tag must still resolve to that exact commit in yetone/alma
    const ls = lsRemoteTag(expectedUpstreamTag);
    if (!ls.ok) {
      bad('upstream tag resolves to the sha', `git ls-remote failed: ${ls.error}`);
      refuse('cannot resolve the upstream tag with git ls-remote');
    }
    if (ls.sha !== expectedUpstreamSha) {
      bad('upstream tag resolves to the sha', `official ${expectedUpstreamTag} resolves to ${ls.sha || '(nothing)'}, expected ${expectedUpstreamSha}`);
      refuse('the upstream tag no longer resolves to the release sha');
    }
    pass('upstream tag resolves to the sha', `official ${expectedUpstreamTag} = ${ls.sha.slice(0, 12)}`);
    // the series manifest at the run head must turn that upstream into the tag
    let manifest = null;
    try {
      manifest = JSON.parse(ghText(['api', `repos/${repo}/contents/.github/onebot/series-manifest.json?ref=${run.head_sha}`, '-H', 'Accept: application/vnd.github.raw']));
    } catch (err) {
      bad('series manifest', `cannot read series-manifest.json at ${run.head_sha.slice(0, 12)}: ${String(err.stderr || err.message).trim()}`);
      refuse('cannot read the series manifest at the run head');
    }
    const baseOfSeries = String(manifest.patchBaseVersion || '');
    const fullSeries = String(manifest.patchVersion || '');
    const suffix = fullSeries.startsWith(`${baseOfSeries}-onebot.`) ? fullSeries.slice(baseOfSeries.length) : '';
    const wantTag = /^-onebot\.[0-9]+$/.test(suffix) ? `v${expectedUpstreamTag.replace(/^v/, '')}${suffix}` : '';
    if (wantTag !== expectedTag) {
      bad('expected version for this upstream', `series ${fullSeries} on upstream ${expectedUpstreamTag} gives ${wantTag || '(unparseable)'}, release is ${expectedTag}`);
      refuse('the release tag is not the series-patched version of that upstream');
    }
    pass('expected version for this upstream', `${expectedUpstreamTag} + series ${fullSeries} -> ${wantTag}`);
    ctx.expected = {
      version: expectedVersion,
      tag: expectedTag,
      upstreamTag: expectedUpstreamTag,
      upstreamSha: expectedUpstreamSha,
    };

    // ---- 5. the trusted repository public key -----------------------------
    group('Trusted public key (repository variable — not the package copy)');
    let pubkeyText = String(argv['public-key'] ?? process.env[PUBKEY_ENV] ?? '').trim();
    if (pubkeyText === '') {
      try {
        pubkeyText = ghText(['api', `repos/${repo}/actions/variables/${PUBKEY_ENV}`, '--jq', '.value']);
      } catch (err) {
        bad('trusted public key', `cannot read repository variable ${PUBKEY_ENV}: ${String(err.stderr || err.message).trim()}`);
        refuse(`cannot read repository variable ${PUBKEY_ENV}`);
      }
    }
    const pubkey = parsePublicKey(pubkeyText);
    pass('trusted public key', `${PUBKEY_ENV}: 32-byte Ed25519 key (sha256(raw) ${sha256Hex(pubkey.raw).slice(0, 12)})`);

    // ---- 6. public latest feed over HTTPS ----------------------------------
    group('Public latest feed over HTTPS');
    const latestBase = `${webBase}/${repo}/releases/latest/download/`;
    const feedUrl = `${latestBase}${FEED_NAME}`;
    const feedResp = await httpGetChain(feedUrl, { allowLocal, maxBytes: 1 << 20 });
    for (const hop of feedResp.chain) {
      if (hop.url.startsWith('https://') && hop.location && !hop.location.startsWith('https://')) {
        bad('HTTPS redirect', `${hop.url} redirects to non-HTTPS ${hop.location}`);
      }
    }
    console.log(`  redirect chain: ${feedResp.chain.map((h) => `${h.status} ${h.url}`).join(' -> ')}`);
    if (feedResp.status !== 200) {
      bad('latest feed fetch', `HTTP ${feedResp.status}`);
      refuse(`the public latest feed answered HTTP ${feedResp.status}`);
    }
    pass('latest feed fetch', `HTTPS 200, ${feedResp.body.length} bytes, ${feedResp.chain.length} hop(s)`);
    const expectFeedUrl = `${webBase}/${repo}/releases/download/${expectedTag}/${FEED_NAME}`;
    const feedHop = feedResp.chain.find((h) => h.url === feedUrl);
    if (!feedHop || feedHop.status !== 302 || feedHop.location !== expectFeedUrl) {
      bad('latest redirect names this run\'s release', `first hop is ${feedHop ? `${feedHop.status} -> ${feedHop.location}` : '(missing)'}, expected 302 -> ${expectFeedUrl}`);
      refuse('the latest feed redirect does not name this run\'s release');
    }
    pass('latest redirect names this run\'s release', `302 -> releases/download/${expectedTag}/${FEED_NAME}`);
    const feedBytes = feedResp.body;
    let feed;
    try {
      feed = parseFeed(feedBytes.toString('utf8'));
    } catch (err) {
      bad('latest feed parse', err.message);
      refuse(`the latest feed cannot be parsed: ${err.message}`);
    }
    if (feed.version !== expectedVersion) {
      bad('latest feed version', `feed says ${feed.version}, this run's expected version is ${expectedVersion}`);
      refuse('the latest feed does not serve this run\'s expected version');
    }
    pass('latest feed version', `${feed.version} == ${expectedVersion}`);
    if (feed.product !== FEED_PRODUCT) {
      bad('latest feed product', `feed says ${feed.product}, expected ${FEED_PRODUCT}`);
      refuse('latest feed product mismatch');
    }
    pass('latest feed product', feed.product);
    if (feed.files.length !== 1) {
      bad('latest feed files', `feed lists ${feed.files.length} files, expected exactly 1`);
      refuse('latest feed must list exactly one file');
    }
    const entry = feed.files[0];
    const zipName = `${ARTIFACT_PREFIX}-${expectedVersion}-win-x64.zip`;
    if (entry.url !== zipName) {
      bad('latest feed asset name', `feed names ${JSON.stringify(entry.url)}, expected ${zipName}`);
      refuse('latest feed asset name mismatch');
    }
    pass('latest feed asset name', entry.url);
    // SHA256SUMS.txt attached to the release pins the feed bytes and the zip.
    const sumsUrl = `${webBase}/${repo}/releases/download/${expectedTag}/SHA256SUMS.txt`;
    const sumsResp = await httpGetChain(sumsUrl, { allowLocal, maxBytes: 1 << 20 });
    if (sumsResp.status !== 200) {
      bad('release SHA256SUMS.txt', `HTTP ${sumsResp.status}`);
      refuse('release SHA256SUMS.txt missing');
    }
    const sums = new Map();
    for (const l of sumsResp.body.toString('utf8').split(/\r?\n/)) {
      const m = /^([0-9a-f]{64})\s+\*?(.+)$/.exec(l.trim());
      if (m) sums.set(m[2], m[1]);
    }
    const feedSha256 = sha256Hex(feedBytes);
    if (sums.get(FEED_NAME) !== feedSha256) {
      bad('latest feed bytes are the pinned ones', `SHA256SUMS.txt says ${String(sums.get(FEED_NAME)).slice(0, 16)}…, the latest feed serves ${feedSha256.slice(0, 16)}…`);
      refuse('the latest feed bytes differ from the release SHA256SUMS.txt');
    }
    pass('latest feed bytes are the pinned ones', `sha256 ${feedSha256.slice(0, 16)}… == SHA256SUMS.txt`);

    // ---- 7. the ZIP: length, hashes, signature ----------------------------
    group('ZIP asset over HTTPS');
    const zipUrl = `${latestBase}${zipName}`;
    const zipPath = path.join(workDir, zipName);
    fs.rmSync(zipPath, { force: true });
    let zipResp;
    try {
      zipResp = await httpDownloadToFile(zipUrl, zipPath, { allowLocal });
    } catch (err) {
      bad('zip download', err.message);
      refuse(`zip download failed: ${err.message}`);
    }
    const zipHop = zipResp.chain.find((h) => h.url === zipUrl);
    const expectZipUrl = `${webBase}/${repo}/releases/download/${expectedTag}/${zipName}`;
    if (!zipHop || zipHop.status !== 302 || zipHop.location !== expectZipUrl) {
      bad('zip redirect names this run\'s release', `first hop is ${zipHop ? `${zipHop.status} -> ${zipHop.location}` : '(missing)'}, expected 302 -> ${expectZipUrl}`);
      refuse('the zip redirect does not name this run\'s release');
    }
    pass('zip redirect names this run\'s release', `302 -> releases/download/${expectedTag}/${zipName}`);
    pass('zip download', `HTTPS 200, ${zipResp.bytes} bytes (content-length ${zipResp.declared}), ${zipResp.chain.length} hop(s)`);
    const zipBuf = fs.readFileSync(zipPath);
    if (zipBuf.length !== zipResp.bytes) refuse('zip size changed while reading');
    if (zipBuf.length !== entry.size) {
      bad('zip length', `downloaded ${zipBuf.length} bytes, the feed says ${entry.size}`);
      refuse('zip length differs from the feed');
    }
    pass('zip length', `${zipBuf.length} bytes == feed size`);
    const zipSha256 = sha256Hex(zipBuf);
    if (sums.get(zipName) !== zipSha256) {
      bad('zip sha256 is the pinned one', `SHA256SUMS.txt says ${String(sums.get(zipName)).slice(0, 16)}…, downloaded zip is ${zipSha256.slice(0, 16)}…`);
      refuse('zip sha256 differs from the release SHA256SUMS.txt');
    }
    pass('zip sha256 is the pinned one', `${zipSha256} == SHA256SUMS.txt`);
    const zipSha512 = sha512Digest(zipBuf);
    if (zipSha512.toString('base64') !== entry.sha512) {
      bad('zip sha512', 'downloaded sha512 differs from the feed sha512');
      refuse('zip sha512 differs from the feed');
    }
    pass('zip sha512', `matches the feed (${entry.sha512.slice(0, 16)}…)`);
    const zipSig = verifyEd25519(pubkey.keyObject, zipSha512, entry.signature);
    if (zipSig !== '') {
      bad('feed signature', zipSig);
      refuse(`the feed signature does not verify: ${zipSig}`);
    }
    pass('feed signature', 'Ed25519 over the zip raw SHA-512 digest verifies with the trusted repository public key');
    if (feed.path !== '' && feed.path !== entry.url) {
      bad('feed path', `top-level path ${feed.path} != files[0].url ${entry.url}`);
      refuse('feed path mismatch');
    }
    pass('feed path', feed.path || '(none)');

    // ---- 8. package contents (read as data only) --------------------------
    group('Package contents (never executed)');
    const zip = zipDirectory(zipPath);
    const names = zip.entries.map((e) => e.name);
    const outside = names.filter((n) => !n.startsWith(`${ZIP_TOP}/`));
    if (outside.length > 0) {
      bad('zip top-level directory', `${outside.length} entries outside the single ${ZIP_TOP}/ directory`);
      refuse('the zip has entries outside the single Alma/ directory');
    }
    pass('zip top-level directory', `one top-level ${ZIP_TOP}/, ${names.length} entries`);
    const unsafe = names.filter((n) => n.startsWith('/') || n.includes('\\') || n.split('/').includes('..'));
    if (unsafe.length) {
      bad('zip path safety', unsafe.slice(0, 3).join(', '));
      refuse('the zip holds unsafe entry names');
    }
    pass('zip path safety', 'no absolute, backslash or parent-relative entries');
    const byName = new Map(zip.entries.filter((e) => !e.name.endsWith('/')).map((e) => [e.name, e]));
    for (const f of REQUIRED_FILES) {
      if (!byName.has(`${ZIP_TOP}/${f}`)) {
        bad('required app file', `${ZIP_TOP}/${f} is missing from the zip`);
        refuse(`the zip is missing ${ZIP_TOP}/${f}`);
      }
    }
    pass('required app files', `${REQUIRED_FILES.length} files present`);
    const cfg = parseAppUpdateYaml(zipRead(zip, byName.get(`${ZIP_TOP}/${APP_UPDATE_YML}`)).toString('utf8'));
    const cfgProblems = [];
    if (cfg.provider !== 'generic') cfgProblems.push(`provider=${JSON.stringify(cfg.provider)}`);
    if (cfg.source !== FEED_SOURCE) cfgProblems.push(`source=${JSON.stringify(cfg.source)}`);
    if (cfg.url !== latestBase) cfgProblems.push(`url=${JSON.stringify(cfg.url)}`);
    if (cfg.product !== FEED_PRODUCT) cfgProblems.push(`product=${JSON.stringify(cfg.product)}`);
    if (cfg.channel !== 'latest') cfgProblems.push(`channel=${JSON.stringify(cfg.channel)}`);
    if (cfg.publicKey !== pubkey.text) cfgProblems.push('publicKey is not the trusted repository key');
    if (cfgProblems.length) {
      bad('app-update.yml in package', cfgProblems.join('; '));
      refuse('the package app-update.yml does not name this feed / the trusted key');
    }
    pass('app-update.yml in package', `source ${FEED_SOURCE}, url ${latestBase}, product ${FEED_PRODUCT}, publicKey == trusted key`);
    const versionStamp = zipRead(zip, byName.get(`${ZIP_TOP}/alma-server/VERSION`)).toString('utf8');
    if (!versionStamp.includes(`alma-server ${expectedVersion}`)) {
      bad('package VERSION stamp', JSON.stringify(versionStamp.split(/\r?\n/)[0]));
      refuse('the package VERSION stamp does not name the expected version');
    }
    pass('package VERSION stamp', versionStamp.split(/\r?\n/)[0]);
    const serverMjs = zipRead(zip, byName.get(`${ZIP_TOP}/alma-server/lib/server.mjs`));
    if (!serverMjs.subarray(0, 400).toString('utf8').includes(`// alma-version: ${expectedVersion}`)) {
      bad('package server.mjs version header', 'the // alma-version: header does not name the expected version');
      refuse('the package server.mjs header does not name the expected version');
    }
    pass('package server.mjs version header', `// alma-version: ${expectedVersion}`);
    for (const m of ONEBOT_MARKERS) {
      const e = byName.get(`${ZIP_TOP}/${m.file}`);
      if (!e) {
        bad('OneBot evidence', `${ZIP_TOP}/${m.file} is missing`);
        refuse(`OneBot evidence missing: ${ZIP_TOP}/${m.file}`);
      }
      const data = zipRead(zip, e);
      if (!data.includes(Buffer.from(m.text))) {
        bad('OneBot evidence', `${m.label} ("${m.text}") not found in ${m.file}`);
        refuse(`OneBot evidence missing: ${m.label}`);
      }
      pass('OneBot evidence', `${m.label} present in ${m.file}`);
    }
    if (!/-onebot\.[0-9]+$/.test(expectedVersion)) {
      bad('OneBot version suffix', `${expectedVersion} carries no -onebot.N suffix`);
      refuse('the expected version carries no OneBot suffix');
    }
    pass('OneBot version suffix', expectedVersion);

    // ---- 9. /releases/latest is this run's release -----------------------
    group('Published latest release');
    const latestResp = await httpGetChain(`${apiBase}/repos/${repo}/releases/latest`, { allowLocal, maxBytes: 4 << 20 });
    if (latestResp.status !== 200) {
      bad('public releases/latest', `HTTP ${latestResp.status}`);
      refuse('public releases/latest is not reachable');
    }
    let latest;
    try {
      latest = JSON.parse(latestResp.body.toString('utf8'));
    } catch (err) {
      bad('public releases/latest', `not JSON: ${err.message}`);
      refuse('public releases/latest is not JSON');
    }
    if (latest.tag_name !== expectedTag) {
      bad('releases/latest', `latest is ${latest.tag_name}, expected this run's release ${expectedTag}`);
      refuse('releases/latest is not this run\'s release');
    }
    if (latest.draft === true || latest.prerelease === true) {
      bad('releases/latest', `latest is draft=${latest.draft} prerelease=${latest.prerelease}`);
      refuse('releases/latest is a draft or prerelease');
    }
    pass('releases/latest', `${latest.tag_name} (published ${latest.published_at})`);
    const latestAssets = (latest.assets || []).map((a) => a.name).sort();
    const wantAssets = [zipName, FEED_NAME, 'SHA256SUMS.txt'].sort();
    if (JSON.stringify(latestAssets) !== JSON.stringify(wantAssets)) {
      bad('latest release assets', `assets are ${latestAssets.join(', ')}, expected ${wantAssets.join(', ')}`);
      refuse('the latest release assets are not the three expected ones');
    }
    pass('latest release assets', wantAssets.join(', '));

    // ---- accepted ---------------------------------------------------------
    ctx.state = 'success';
    ctx.reason = `published release ${expectedTag} verified: public latest + feed redirect + zip length/sha256/sha512 + Ed25519 signature (repository variable ${PUBKEY_ENV}) + in-package version + OneBot evidence + upstream ${expectedUpstreamTag}=${expectedUpstreamSha}`;
    console.log('\nACCEPTED (green) — the public latest feed serves this run\'s signed release.');
    return 0;
  } catch (err) {
    if (!(err instanceof Refusal)) {
      console.error(err?.stack ?? err);
    }
    if (ctx.state === 'running') ctx.state = 'failure';
    if (ctx.state !== 'cancelled' && ctx.state !== 'invalid') {
      // keep the classified state (failure/cancelled/invalid); record the reason
    }
    ctx.reason = ctx.reason || (err instanceof Refusal ? err.message : String(err?.message ?? err));
    console.error(`\n::error::${String(ctx.reason).split('\n').join('\n::error::')}`);
    return 1;
  } finally {
    writeSummary(summaryFile, jsonOut);
  }
}

// ---------------------------------------------------------------------------
// summary
// ---------------------------------------------------------------------------
const STATE_LABEL = {
  success: '✅ SUCCESS — published release verified',
  skipped: '⏭️ SKIPPED — no new release to verify',
  failure: '❌ FAILURE — acceptance did not pass',
  cancelled: '⛔ CANCELLED — the release run was cancelled; nothing accepted',
  invalid: '❌ REJECTED — not a trusted completed release-workflow run',
  running: '❌ INCOMPLETE — acceptance did not finish',
};
function writeSummary(summaryFile, jsonOut) {
  const L = [];
  L.push('## OneBot fork · post-release acceptance (read-only)');
  L.push('');
  L.push(`**Verdict: ${STATE_LABEL[ctx.state] || `❌ INCOMPLETE — state ${ctx.state}`}**`);
  L.push('');
  const r = ctx.run;
  if (r) {
    L.push('| item | value |');
    L.push('|---|---|');
    L.push(`| triggering run | [#${r.id}](${r.url}) — conclusion \`${r.conclusion}\` (event \`${r.event}\`, attempt ${r.attempt}) |`);
    L.push(`| head sha | \`${r.head_sha}\` |`);
    if (ctx.expected) {
      L.push(`| expected version | \`${ctx.expected.version}\` (release \`${ctx.expected.tag}\`) |`);
      L.push(`| expected upstream | \`${ctx.expected.upstreamTag}\` = \`${ctx.expected.upstreamSha}\` |`);
    }
    if (ctx.evidence) {
      L.push(`| evidence | \`${ctx.evidence.artifact}\` → decision \`${ctx.evidence.decision}\`, channel \`${ctx.evidence.channel}\`, version \`${ctx.evidence.version}\` |`);
    }
  }
  if (ctx.reason) {
    L.push('');
    L.push(`**Reason:** ${ctx.reason}`);
  }
  if (ctx.checks.length) {
    L.push('');
    L.push('| check | result | detail |');
    L.push('|---|---|---|');
    for (const c of ctx.checks) {
      L.push(`| ${c.name.replace(/\|/g, '\\|')} | ${c.ok ? '✅' : '❌'} | ${String(c.detail || '').replace(/\|/g, '\\|')} |`);
    }
  }
  L.push('');
  L.push('> Read-only acceptance: this workflow builds, signs, publishes and installs nothing.');
  const md = `${L.join('\n')}\n`;
  if (summaryFile) {
    try {
      fs.appendFileSync(summaryFile, md, 'utf8');
    } catch {
      /* the step summary is best effort */
    }
  }
  if (jsonOut) {
    try {
      fs.writeFileSync(
        jsonOut,
        `${JSON.stringify({ state: ctx.state, reason: ctx.reason, run: ctx.run, evidence: ctx.evidence, expected: ctx.expected, checks: ctx.checks }, null, 2)}\n`,
        'utf8',
      );
    } catch {
      /* best effort */
    }
  }
}

main().then((code) => {
  process.exitCode = process.exitCode || code || 0;
});
