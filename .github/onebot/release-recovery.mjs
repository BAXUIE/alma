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
import { spawnSync } from 'node:child_process';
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
// local assets
// ---------------------------------------------------------------------------
function sha256File(file) {
  const h = crypto.createHash('sha256');
  const fd = fs.openSync(file, 'r');
  const buf = Buffer.allocUnsafe(1 << 20);
  let size = 0;
  try {
    for (;;) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n <= 0) break;
      h.update(buf.subarray(0, n));
      size += n;
    }
  } finally {
    fs.closeSync(fd);
  }
  return { size, sha256: h.digest('hex') };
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
    const { size, sha256 } = sha256File(file);
    return { name, file, size, sha256 };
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
// gh api runner
// ---------------------------------------------------------------------------
function makeApi({ ghOverride, env, timeouts, tmpDir }) {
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

  function upload(pathname, file) {
    return finish(
      runGh(
        ['api', '--method', 'POST', pathname, '-H', 'Content-Type: application/octet-stream', '--input', file],
        timeouts.upload,
      ),
    );
  }

  function remove(pathname) {
    return finish(runGh(['api', '--method', 'DELETE', pathname], timeouts.write));
  }

  return { get, writeJson, upload, remove };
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
  if (kind === 'incomplete') {
    return [
      'The draft was not complete/verified before publish, so it was never made public.',
      'Nothing changed for users: the previously published release stays latest; inspect the draft assets and re-run.',
    ];
  }
  return ['No release was published by this attempt; the previously published release stays latest.'];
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

  const api = makeApi({ ghOverride, env, timeouts, tmpDir });

  async function backoff(attempt, stage, reason) {
    const ms = Math.min(backoffBaseMs * 2 ** attempt, BACKOFF_CAP_MS);
    result.attempts.push({ stage, attempt: attempt + 1, reason: redact(reason, secrets), backoffMs: ms });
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
        () => api.writeJson('PATCH', `repos/${repo}/releases/${release.id}`, { name: title, body: notesBody }),
        async () => {
          const r = await readReleaseById(api, repo, release.id);
          if (!r.ok) return r;
          return { ok: String(r.release.name || '') === title && String(r.release.body || '') === notesBody, value: r.release, transient: true };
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
      () => api.upload(`repos/${repo}/releases/${release.id}/assets?name=${encodeURIComponent(asset.name)}`, asset.file),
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
  note('verify-complete', `all ${assets.length} asset(s) present with matching size+sha256; target ok; ready to publish`);

  // ---- 6. publish (draft -> latest published release) -----------------------
  const pub = await writeAndReconcile(
    'publish',
    () => api.writeJson('PATCH', `repos/${repo}/releases/${release.id}`, { draft: false, make_latest: 'true' }),
    async () => {
      const r = await readReleaseById(api, repo, release.id);
      if (!r.ok) return r;
      return { ok: r.release.draft === false, value: r.release, transient: true };
    },
  );
  if (!pub.ok) return fail('publish', pub.kind, pub);
  release = pub.value || release;
  note('publish', `release ${tag} is now published as latest${pub.reconciledAfterFailure ? ' — reconciled after a failed/timed-out response' : ''}`);

  // ---- 7. confirm /releases/latest is this release --------------------------
  const latestFinal = await getWithRetry('verify-latest', async () => {
    const l = await readLatest(api, repo);
    if (!l.ok) return l;
    if (l.latest && l.latest.tag_name === tag) return { ok: true, value: l.latest };
    return { ok: false, kind: 'error', transient: true, message: `releases/latest is ${l.latest ? l.latest.tag_name : 'none'}, not ${tag}` };
  });
  if (!latestFinal.ok) return fail('verify-latest', latestFinal.kind, latestFinal);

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
  --json-out <file>          write the (redacted) result JSON
  --quiet                    only the RESULT line on stdout

Output: one stdout line  RELEASE_RECOVERY_RESULT {json}.  Exit 0 = published
or already-published, 1 = failed (see diagnostics in the JSON).`;
}

export async function main(argv = process.argv.slice(2)) {
  const a = parseArgs(argv);
  if (a.help || a.h) {
    process.stdout.write(`${usage()}\n`);
    return 0;
  }
  const cmd = a._[0] || 'publish-stable';
  if (cmd !== 'publish-stable') {
    process.stderr.write(`release-recovery: unknown command ${JSON.stringify(cmd)}\n${usage()}\n`);
    return 2;
  }
  const num = (v, d) => (v === undefined || v === true || v === '' ? d : Number(v));
  const env = process.env;
  const r = await publishStableRelease({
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
    quiet: !!a.quiet,
    env,
  });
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
