#!/usr/bin/env node
// Offline tests for .github/onebot/release-recovery.mjs (stable publish with
// failure recovery).
//
//   node --test .github/onebot/release-recovery.test.mjs
//
// No network, no real GitHub:
//  - a fake `gh` (written to a temp dir, wired through RELEASE_RECOVERY_GH)
//    keeps a JSON state file that plays the GitHub releases API (list/get/
//    create/patch/assets/delete/download asset, latest, branch head) and can
//    inject failures per call (HTTP 403/401/422/5xx, timeouts before/after
//    the server applied the write, tokens echoed in error text, corrupted
//    readback bytes);
//  - a local HTTP server plays the public latest-feed URL
//    (/BAXUIE/alma/releases/latest/download/<asset> -> 302 -> /assets/<asset>)
//    and serves whatever the fake state says the latest release's assets are,
//    with per-test overrides;
//  - the three release-assets files are really "signed": an Ed25519 key pair
//    is generated per run and latest.yml carries the real sha512 + signature
//    of the zip.
import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { publishStableRelease, redact, classifyGhResult } from './release-recovery.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const script = path.join(here, 'release-recovery.mjs');

const REPO = 'BAXUIE/alma';
const VERSION = '0.4.3155-onebot.6';
const TAG = `v${VERSION}`;
const OLD_VERSION = '0.4.3154-onebot.6';
const OLD_TAG = `v${OLD_VERSION}`;
const TARGET = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678';
const OTHER_SHA = 'ffffffffffffffffffffffffffffffffffffffff';
const OLD_SHA = '0000000000000000000000000000000000000000';
const TOKEN = `ghp_${'A'.repeat(36)}`;
const FAKE_TOKEN = `ghp_${'B'.repeat(36)}`;

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

// ---------------------------------------------------------------------------
// signed fixture assets (real Ed25519 signature over the zip's sha512 digest)
// ---------------------------------------------------------------------------
const KEYS = crypto.generateKeyPairSync('ed25519');
const PUB_B64 = KEYS.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64');

function buildAssets(version, zipSeed) {
  const zipName = `alma-${version}-win-x64.zip`;
  const zipBuf = Buffer.from(zipSeed.repeat(40));
  const zipSha256 = sha256(zipBuf);
  const zipSha512 = crypto.createHash('sha512').update(zipBuf).digest();
  const signature = crypto.sign(null, zipSha512, KEYS.privateKey).toString('base64');
  const feedText = [
    `version: ${version}`,
    'product: alma-native-onebot',
    'files:',
    `  - url: ${zipName}`,
    `    sha512: ${zipSha512.toString('base64')}`,
    `    size: ${zipBuf.length}`,
    `    signature: ${signature}`,
    `path: ${zipName}`,
    `sha512: ${zipSha512.toString('base64')}`,
    "releaseDate: '2026-12-28T04:00:00.000Z'",
    '',
  ].join('\n');
  const feedBuf = Buffer.from(feedText, 'utf8');
  const sumsBuf = Buffer.from(`${zipSha256}  ${zipName}\n${sha256(feedBuf)}  latest.yml\n`, 'utf8');
  return { [zipName]: zipBuf, 'latest.yml': feedBuf, 'SHA256SUMS.txt': sumsBuf };
}

const ASSET_BYTES = buildAssets(VERSION, 'PK\u0003\u0004onebot zip payload ');
const OLD_ASSET_BYTES = buildAssets(OLD_VERSION, 'PK\u0003\u0004old stable payload ');
const ZIP_NAME = `alma-${VERSION}-win-x64.zip`;

// ---------------------------------------------------------------------------
// fake gh: a tiny state machine for the subset of the GitHub releases API the
// module uses.  Failure injection: scenario.failures = [{op, mode, times, tokenInError}]
//   op: list | latest | get-release | branch | create | edit | publish |
//       set-latest | upload:<asset> | delete-asset | get-asset   (or '*')
//   mode: '403' | '401' | '422' | '500' | '502' ...      -> error, nothing applied
//         '403_after' | '422_after' | '502_after'        -> state applied, then error
//         'timeout_after' | 'network_after'              -> state applied, then network error
//         'timeout_no_apply' | 'network'                 -> network error, nothing applied
//   scenario.corruptReadback = ['latest.yml']            -> get-asset returns flipped bytes
// ---------------------------------------------------------------------------
const FAKE_GH = String.raw`#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const dir = process.env.FAKE_GH_DIR;
const statePath = path.join(dir, 'state.json');
const scenarioPath = path.join(dir, 'scenario.json');
const state = JSON.parse(fs.readFileSync(statePath, 'utf8'));
const scenario = fs.existsSync(scenarioPath) ? JSON.parse(fs.readFileSync(scenarioPath, 'utf8')) : { failures: [] };
const args = process.argv.slice(2);
if (args[0] !== 'api') { console.error('fake gh: only api is supported'); process.exit(2); }

let method = 'GET';
let inputFile = null;
let p = null;
for (let i = 1; i < args.length; i += 1) {
  const a = args[i];
  if (a === '--method' || a === '-X') { method = String(args[i + 1]).toUpperCase(); i += 1; continue; }
  if (a === '--input') { inputFile = args[i + 1]; i += 1; continue; }
  if (a === '-H' || a === '--header') { i += 1; continue; }
  if (a.startsWith('-')) continue;
  if (p === null) p = a;
}
if (!p) { console.error('fake gh: no path'); process.exit(2); }

let op = 'other';
let uploadName = null;
let reqBody = null;
const relId = (() => { const m = p.match(/\/releases\/(\d+)(?:\/|$)/); return m ? m[1] : null; })();

if (method === 'GET' && /^repos\/[^/]+\/[^/]+\/releases(\?|$)/.test(p)) op = 'list';
else if (method === 'GET' && /^repos\/[^/]+\/[^/]+\/releases\/latest$/.test(p)) op = 'latest';
else if (method === 'GET' && /^repos\/[^/]+\/[^/]+\/releases\/\d+$/.test(p)) op = 'get-release';
else if (method === 'GET' && /^repos\/[^/]+\/[^/]+\/releases\/assets\/\d+$/.test(p)) op = 'get-asset';
else if (method === 'GET' && /^repos\/[^/]+\/[^/]+\/branches\//.test(p)) op = 'branch';
else if (method === 'POST' && /^repos\/[^/]+\/[^/]+\/releases$/.test(p)) op = 'create';
else if (method === 'PATCH' && /^repos\/[^/]+\/[^/]+\/releases\/\d+$/.test(p)) {
  reqBody = JSON.parse(fs.readFileSync(inputFile, 'utf8'));
  if (reqBody && reqBody.draft === false) op = 'publish';
  else if (reqBody && reqBody.make_latest === 'true' && reqBody.draft === undefined) op = 'set-latest';
  else op = 'edit';
} else if (method === 'POST' && /^repos\/[^/]+\/[^/]+\/releases\/\d+\/assets\?name=/.test(p)) {
  uploadName = decodeURIComponent(p.slice(p.indexOf('name=') + 5));
  op = 'upload:' + uploadName;
} else if (method === 'DELETE' && /^repos\/[^/]+\/[^/]+\/releases\/assets\/\d+$/.test(p)) op = 'delete-asset';
if (op === 'create' && !reqBody) reqBody = JSON.parse(fs.readFileSync(inputFile, 'utf8'));

state.failCounts = state.failCounts || {};
let failure = null;
for (let i = 0; i < (scenario.failures || []).length; i += 1) {
  const f = scenario.failures[i];
  if (f.op !== op && f.op !== '*') continue;
  const used = state.failCounts[i] || 0;
  const times = f.times === undefined ? 1 : f.times;
  if (used < times) { state.failCounts[i] = used + 1; failure = f; break; }
}
const HTTP_MSG = {
  '400': 'gh: Bad Request (HTTP 400)',
  '401': 'gh: Bad credentials (HTTP 401)',
  '403': 'gh: Resource not accessible by integration (HTTP 403)',
  '404': 'gh: Not Found (HTTP 404)',
  '422': 'gh: Validation Failed (HTTP 422)',
  '429': 'gh: Too Many Requests (HTTP 429)',
  '500': 'gh: Internal Server Error (HTTP 500)',
  '502': 'gh: Server Error (HTTP 502)',
  '503': 'gh: Service Unavailable (HTTP 503)',
};
function save() { fs.writeFileSync(statePath, JSON.stringify(state), 'utf8'); }
function failMsg(text) {
  const extra = failure && failure.tokenInError ? ' (Authorization: token ' + '${FAKE_TOKEN}' + ')' : '';
  console.error(text + extra);
}
function record(failed) {
  const c = { op, method, path: p, failed: failed || null };
  if (reqBody) c.body = { tag_name: reqBody.tag_name, target_commitish: reqBody.target_commitish, draft: reqBody.draft, make_latest: reqBody.make_latest, name: reqBody.name };
  state.calls.push(c);
}

const mode = failure ? String(failure.mode) : null;
const afterHttp = mode ? /^(\d{3})_after$/.exec(mode) : null;
const appliesAfter = mode === 'timeout_after' || mode === 'network_after' || !!afterHttp;
if (failure && !appliesAfter) {
  record(mode);
  if (mode === 'timeout_no_apply' || mode === 'network') failMsg('error connecting to api.github.com: i/o timeout');
  else failMsg(HTTP_MSG[mode] || ('gh: failed (HTTP ' + mode + ')'));
  save();
  process.exit(1);
}

let out = null;
let rawOut = null;
let notFound = false;
const findById = (id) => state.releases.find((x) => String(x.id) === String(id));
if (op === 'list') {
  out = state.releases;
} else if (op === 'latest') {
  const r = state.releases.find((x) => x.tag_name === state.latest && x.draft === false);
  if (r) out = r; else notFound = true;
} else if (op === 'branch') {
  const br = p.replace(/^repos\/[^/]+\/[^/]+\/branches\//, '');
  const sha = (state.branchHeads || {})[br];
  if (sha) out = { commit: { sha } }; else notFound = true;
} else if (op === 'get-release') {
  const r = findById(relId);
  if (r) out = r; else notFound = true;
} else if (op === 'get-asset') {
  const aid = p.slice(p.lastIndexOf('/') + 1);
  let found = null;
  for (const r of state.releases) {
    const a = (r.assets || []).find((x) => String(x.id) === String(aid));
    if (a) { found = a; break; }
  }
  if (!found || !found._b64) notFound = true;
  else {
    let bytes = Buffer.from(found._b64, 'base64');
    const corrupt = (scenario.corruptReadback || []).indexOf(found.name) >= 0 || (scenario.corruptReadback || []).indexOf('*') >= 0;
    if (corrupt) {
      bytes = Buffer.from(bytes);
      if (bytes.length) bytes[0] ^= 0xff; else bytes = Buffer.from('x');
    }
    rawOut = bytes;
  }
} else if (op === 'create') {
  const rel = {
    id: state.nextId++, tag_name: reqBody.tag_name, name: reqBody.name || '', body: reqBody.body || '',
    draft: reqBody.draft !== false, prerelease: reqBody.prerelease === true,
    target_commitish: reqBody.target_commitish || '', assets: [],
  };
  state.releases.push(rel);
  out = rel;
} else if (op === 'edit' || op === 'publish' || op === 'set-latest') {
  const r = findById(relId);
  if (!r) notFound = true;
  else {
    if (typeof reqBody.name === 'string') r.name = reqBody.name;
    if (typeof reqBody.body === 'string') r.body = reqBody.body;
    if (reqBody.draft === false) r.draft = false;
    if (reqBody.make_latest === 'true') state.latest = r.tag_name;
    out = r;
  }
} else if (op.indexOf('upload:') === 0) {
  const r = findById(relId);
  if (!r) notFound = true;
  else {
    const buf = fs.readFileSync(inputFile);
    const asset = { id: state.nextAssetId++, name: uploadName, size: buf.length, digest: 'sha256:' + crypto.createHash('sha256').update(buf).digest('hex'), state: 'uploaded', _b64: buf.toString('base64') };
    r.assets.push(asset);
    out = asset;
  }
} else if (op === 'delete-asset') {
  const aid = p.slice(p.lastIndexOf('/') + 1);
  for (const r of state.releases) {
    const i = r.assets.findIndex((a) => String(a.id) === String(aid));
    if (i >= 0) r.assets.splice(i, 1);
  }
  out = { ok: true };
} else {
  console.error('fake gh: unsupported fake api call ' + method + ' ' + p);
  save();
  process.exit(2);
}

if (notFound) {
  record('404');
  failMsg(HTTP_MSG['404']);
  save();
  process.exit(1);
}
if (failure) { // *_after modes: the server applied the write, the client still saw an error
  record(mode);
  if (mode === 'network_after') failMsg('error connecting to api.github.com: i/o timeout');
  else if (afterHttp) failMsg(HTTP_MSG[afterHttp[1]] || ('gh: failed (HTTP ' + afterHttp[1] + ')'));
  else failMsg('error connecting to api.github.com: timed out');
  save();
  process.exit(1);
}
record(null);
save();
if (rawOut) process.stdout.write(rawOut);
else process.stdout.write(JSON.stringify(out));
`;

// ---------------------------------------------------------------------------
// test world (fake gh state + local public-feed HTTP server)
// ---------------------------------------------------------------------------
function localAssets() {
  return Object.entries(ASSET_BYTES).map(([name, buf]) => ({
    name,
    size: buf.length,
    sha256: sha256(buf),
    digest: `sha256:${sha256(buf)}`,
  }));
}
function remoteAssetsFromLocal() {
  return Object.entries(ASSET_BYTES).map(([name, buf], i) => ({
    id: 900 + i,
    name,
    size: buf.length,
    digest: `sha256:${sha256(buf)}`,
    _b64: buf.toString('base64'),
  }));
}
function oldReleaseAssets() {
  return Object.entries(OLD_ASSET_BYTES).map(([name, buf], i) => ({
    id: 100 + i,
    name,
    size: buf.length,
    digest: `sha256:${sha256(buf)}`,
    _b64: buf.toString('base64'),
  }));
}

function baseState(over = {}) {
  return {
    releases: [{ id: 1, tag_name: OLD_TAG, name: `OneBot fork ${OLD_TAG}`, body: 'old release', draft: false, prerelease: false, target_commitish: OLD_SHA, assets: oldReleaseAssets() }],
    latest: OLD_TAG,
    branchHeads: { 'onebot/v1': TARGET },
    nextId: 100,
    nextAssetId: 500,
    calls: [],
    failCounts: {},
    ...over,
  };
}

const WORLDS = [];
const SERVERS = [];
after(async () => {
  for (const s of SERVERS) {
    // eslint-disable-next-line no-await-in-loop
    await new Promise((resolve) => s.close(resolve));
  }
  for (const d of WORLDS) fs.rmSync(d, { recursive: true, force: true });
});

function feedHandler(world) {
  return (req, res) => {
    const u = String(req.url || '').split('?')[0];
    let m = /^\/BAXUIE\/alma\/releases\/latest\/download\/(.+)$/.exec(u);
    if (m) {
      res.writeHead(302, { location: `/assets/${m[1]}` });
      res.end();
      return;
    }
    m = /^\/assets\/(.+)$/.exec(u);
    if (!m) {
      res.writeHead(404);
      res.end('not found');
      return;
    }
    const name = decodeURIComponent(m[1]);
    const ov = world.override[name];
    if (typeof ov === 'function') {
      const st = JSON.parse(fs.readFileSync(world.statePath, 'utf8'));
      const v = ov(st);
      if (v === null) {
        res.writeHead(404);
        res.end();
        return;
      }
      if (Buffer.isBuffer(v)) {
        res.writeHead(200, { 'content-type': 'application/octet-stream' });
        res.end(v);
        return;
      }
    } else if (Buffer.isBuffer(ov)) {
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      res.end(ov);
      return;
    } else if (ov === null) {
      res.writeHead(404);
      res.end();
      return;
    }
    let st;
    try {
      st = JSON.parse(fs.readFileSync(world.statePath, 'utf8'));
    } catch (err) {
      res.writeHead(500);
      res.end('state unreadable');
      return;
    }
    const rel = (st.releases || []).find((r) => r.tag_name === st.latest && r.draft === false);
    if (!rel) {
      res.writeHead(404);
      res.end();
      return;
    }
    const a = (rel.assets || []).find((x) => x.name === name);
    if (!a || !a._b64) {
      res.writeHead(404);
      res.end();
      return;
    }
    const buf = Buffer.from(a._b64, 'base64');
    res.writeHead(200, { 'content-length': String(buf.length), 'content-type': 'application/octet-stream' });
    res.end(buf);
  };
}

async function writeWorld({ state = baseState(), failures = null, assets = ASSET_BYTES, override = {}, scenario = {} } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'recovery-t-'));
  WORLDS.push(dir);
  const assetsDir = path.join(dir, 'release-assets');
  fs.mkdirSync(assetsDir, { recursive: true });
  for (const [name, buf] of Object.entries(assets)) fs.writeFileSync(path.join(assetsDir, name), buf);
  fs.writeFileSync(path.join(dir, 'notes.md'), '## OneBot fork release\n\nBuilt on official upstream.\n', 'utf8');
  fs.writeFileSync(path.join(dir, 'fake-gh.mjs'), FAKE_GH, 'utf8');
  fs.writeFileSync(path.join(dir, 'state.json'), JSON.stringify(state), 'utf8');
  const scen = { failures: failures || [], ...scenario };
  if (failures || Object.keys(scenario).length) fs.writeFileSync(path.join(dir, 'scenario.json'), JSON.stringify(scen), 'utf8');
  const world = {
    dir,
    assetsDir,
    notesPath: path.join(dir, 'notes.md'),
    statePath: path.join(dir, 'state.json'),
    fakeGh: path.join(dir, 'fake-gh.mjs'),
    override,
    state: () => JSON.parse(fs.readFileSync(world.statePath, 'utf8')),
  };
  const server = http.createServer(feedHandler(world));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  SERVERS.push(server);
  world.server = server;
  world.feedBase = `http://127.0.0.1:${server.address().port}/BAXUIE/alma/releases/latest/download`;
  return world;
}

function runSpawn(args, world) {
  return new Promise((resolve) => {
    const env = { ...process.env, FAKE_GH_DIR: world.dir, RELEASE_RECOVERY_GH: world.fakeGh, GH_TOKEN: TOKEN };
    const child = spawn(process.execPath, args, { cwd: world.dir, env, windowsHide: true });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => {
      stdout += d;
    });
    child.stderr.on('data', (d) => {
      stderr += d;
    });
    child.on('close', (code) => {
      const line = stdout.split(/\r?\n/).find((l) => l.startsWith('RELEASE_RECOVERY_RESULT '));
      const result = line ? JSON.parse(line.slice('RELEASE_RECOVERY_RESULT '.length)) : null;
      resolve({ status: code, stdout, stderr, result });
    });
  });
}

function runCli(world, extra = []) {
  const args = [
    script, 'publish-stable',
    '--repo', REPO, '--tag', TAG, '--version', VERSION, '--target-sha', TARGET,
    '--branch', 'onebot/v1', '--title', `OneBot fork ${VERSION}`,
    '--notes-file', world.notesPath, '--assets-dir', world.assetsDir,
    '--public-key', PUB_B64, '--feed-base', world.feedBase, '--allow-local-http',
    '--backoff-base-ms', '0', '--verify-retries', '0', '--verify-backoff-ms', '0',
    '--json-out', path.join(world.dir, 'result.json'),
    ...extra,
  ];
  return runSpawn(args, world);
}

function runRollbackCli(world, stateFile, extra = []) {
  const args = [
    script, 'rollback-latest', '--state', stateFile,
    '--feed-base', world.feedBase, '--allow-local-http', '--backoff-base-ms', '0', '--verify-backoff-ms', '0',
    ...extra,
  ];
  return runSpawn(args, world);
}

function libRun(world, extra = {}) {
  const sleeps = [];
  const p = publishStableRelease({
    repo: REPO, tag: TAG, version: VERSION, targetSha: TARGET, branch: 'onebot/v1',
    title: `OneBot fork ${VERSION}`, notesFile: world.notesPath, assetsDir: world.assetsDir,
    publicKey: PUB_B64, feedBase: world.feedBase, allowLocalHttp: true, verifyRetries: 0, verifyBackoffMs: 0,
    env: { ...process.env, FAKE_GH_DIR: world.dir, GH_TOKEN: TOKEN },
    gh: world.fakeGh,
    sleep: async (ms) => {
      sleeps.push(ms);
    },
    log: () => {},
    ...extra,
  });
  return p.then((r) => ({ r, sleeps }));
}

// ---------------------------------------------------------------------------
// positive path
// ---------------------------------------------------------------------------
test('positive: publish runs the full chain (readback, previous stable, public verify) and is accepted', async () => {
  const w = await writeWorld();
  const out = await runCli(w);
  assert.equal(out.status, 0, out.stderr + out.stdout);
  assert.equal(out.result.ok, true);
  assert.equal(out.result.outcome, 'published');
  const st = w.state();
  const rel = st.releases.find((x) => x.tag_name === TAG);
  assert.ok(rel, 'the release exists');
  assert.equal(rel.draft, false, 'the release is published (not draft)');
  assert.equal(rel.target_commitish, TARGET);
  assert.equal(st.latest, TAG);
  assert.equal(rel.assets.length, 3);
  for (const a of rel.assets) assert.equal(a.digest, `sha256:${sha256(ASSET_BYTES[a.name])}`);
  const ops = st.calls.map((c) => c.op);
  assert.equal(ops.filter((o) => o === 'create').length, 1);
  assert.equal(ops.filter((o) => o.startsWith('upload:')).length, 3);
  assert.equal(ops.filter((o) => o === 'publish').length, 1);
  assert.equal(ops.filter((o) => o === 'get-asset').length, 3, 'every draft asset read back byte-for-byte before publish');
  // never creates a git tag / ref and only ever targets this run's sha
  assert.ok(st.calls.every((c) => !/git\/refs/.test(c.path)), 'no git ref/tag call');
  assert.equal(st.calls.find((c) => c.op === 'create').body.target_commitish, TARGET);
  // readback + previous stable snapshot + public verification recorded
  assert.equal(out.result.readback.length, 3);
  assert.ok(out.result.readback.every((r) => r.ok));
  assert.equal(out.result.previousStable.tag, OLD_TAG);
  assert.equal(out.result.previousStable.id, 1);
  assert.equal(out.result.previousStable.latestYmlSha256, sha256(OLD_ASSET_BYTES['latest.yml']));
  assert.equal(out.result.publicVerify.ok, true);
  assert.equal(out.result.publicVerify.attempts, 1);
  const sig = out.result.publicVerify.checks.find((c) => c.name === 'feed signature');
  assert.ok(sig && sig.ok, JSON.stringify(out.result.publicVerify.checks));
  assert.ok(out.result.publicVerify.checks.some((c) => c.name === 'zip download' && c.ok));
  assert.ok(out.result.steps.some((s) => /ready to publish/.test(s.message)));
});

test('idempotent: an already-published complete release is "already-published" with zero writes', async () => {
  const rel = { id: 7, tag_name: TAG, name: `OneBot fork ${VERSION}`, body: 'b', draft: false, prerelease: false, target_commitish: TARGET, assets: remoteAssetsFromLocal() };
  const w = await writeWorld({ state: baseState({ releases: [rel], latest: TAG }) });
  const out = await runCli(w);
  assert.equal(out.status, 0, out.stderr + out.stdout);
  assert.equal(out.result.outcome, 'already-published');
  assert.equal(w.state().calls.filter((c) => c.method !== 'GET').length, 0, 'no write at all');
});

test('a published release for another target is refused (published-mismatch), never overwritten', async () => {
  const rel = { id: 7, tag_name: TAG, name: 'x', body: 'b', draft: false, prerelease: false, target_commitish: OTHER_SHA, assets: remoteAssetsFromLocal() };
  const w = await writeWorld({ state: baseState({ releases: [rel], latest: TAG }) });
  const out = await runCli(w);
  assert.equal(out.status, 1);
  assert.equal(out.result.kind, 'published-mismatch');
  assert.equal(w.state().calls.filter((c) => c.method !== 'GET').length, 0);
  assert.equal(w.state().latest, TAG, 'nothing changed');
});

test("resume: this run's draft with partial assets only uploads the missing / mismatched ones", async () => {
  const draft = {
    id: 9, tag_name: TAG, name: `OneBot fork ${VERSION}`, body: '## OneBot fork release\n\nBuilt on official upstream.\n', draft: true, prerelease: false, target_commitish: TARGET,
    assets: [
      { id: 901, name: 'latest.yml', size: ASSET_BYTES['latest.yml'].length, digest: `sha256:${sha256(ASSET_BYTES['latest.yml'])}`, _b64: ASSET_BYTES['latest.yml'].toString('base64') },
      { id: 902, name: ZIP_NAME, size: 12, digest: `sha256:${'deadbeef'.repeat(8)}` },
    ],
  };
  const w = await writeWorld({ state: baseState({ releases: [baseState().releases[0], draft] }) });
  const out = await runCli(w);
  assert.equal(out.status, 0, out.stderr + out.stdout);
  assert.equal(out.result.outcome, 'published');
  const st = w.state();
  const ops = st.calls.map((c) => c.op);
  assert.equal(ops.filter((o) => o === 'create').length, 0, 'draft reused, not recreated');
  const uploads = st.calls.filter((c) => c.op.startsWith('upload:')).map((c) => c.op.slice(7)).sort();
  assert.deepEqual(uploads, ['SHA256SUMS.txt', ZIP_NAME].sort(), 'only the missing and the stale asset are uploaded');
  assert.equal(ops.filter((o) => o === 'delete-asset').length, 1, 'the stale asset was removed first');
  assert.equal(st.latest, TAG);
  assert.equal(st.releases.find((x) => x.tag_name === TAG).draft, false);
});

test('a draft for another target is refused (target-mismatch) and left untouched', async () => {
  const draft = { id: 9, tag_name: TAG, name: TAG, body: '', draft: true, prerelease: false, target_commitish: OTHER_SHA, assets: [] };
  const w = await writeWorld({ state: baseState({ releases: [baseState().releases[0], draft] }) });
  const out = await runCli(w);
  assert.equal(out.status, 1);
  assert.equal(out.result.kind, 'target-mismatch');
  assert.equal(w.state().calls.filter((c) => c.method !== 'GET').length, 0, 'never retargets or edits that draft');
  assert.equal(w.state().latest, OLD_TAG);
});

// ---------------------------------------------------------------------------
// transient network errors: retries with backoff, at most 3
// ---------------------------------------------------------------------------
test('transient: a 502 on create is retried with exponential backoff (1s, 2s) and succeeds', async () => {
  const w = await writeWorld({ failures: [{ op: 'create', mode: '502', times: 2 }] });
  const { r, sleeps } = await libRun(w);
  assert.equal(r.ok, true, JSON.stringify(r.diagnostics));
  assert.equal(r.outcome, 'published');
  assert.deepEqual(sleeps, [1000, 2000]);
  assert.equal(w.state().calls.filter((c) => c.op === 'create').length, 3);
});

test('transient: retries stop at 3 (4 attempts), nothing is published, old release kept', async () => {
  const w = await writeWorld({ failures: [{ op: 'upload:latest.yml', mode: '502', times: 99 }] });
  const out = await runCli(w);
  assert.equal(out.status, 1);
  assert.equal(out.result.ok, false);
  assert.equal(out.result.kind, 'transient');
  assert.equal(out.result.failedAt, 'upload:latest.yml');
  const st = w.state();
  assert.equal(st.calls.filter((c) => c.op === 'create').length, 1);
  assert.equal(st.calls.filter((c) => c.op === 'upload:latest.yml').length, 4, '1 attempt + 3 retries');
  assert.equal(st.calls.filter((c) => c.op === 'publish').length, 0);
  assert.equal(st.latest, OLD_TAG, 'old release stays latest');
  assert.equal(st.releases.find((x) => x.tag_name === TAG).draft, true, 'draft stays a draft');
  const d = out.result.diagnostics;
  assert.equal(d.kind, 'transient');
  assert.equal(d.oldReleaseKept, true);
  assert.equal(d.latestBefore, OLD_TAG);
  assert.equal(d.latestAfter, OLD_TAG);
  assert.equal(d.keptAssets.length, 3);
  assert.ok(d.keptAssets.every((a) => fs.existsSync(a.path)), 'signed assets stay on disk');
});

test('timeout after create that actually succeeded: reconciled, not created twice', async () => {
  const w = await writeWorld({ failures: [{ op: 'create', mode: 'timeout_after', times: 1 }] });
  const out = await runCli(w);
  assert.equal(out.status, 0, out.stderr + out.stdout);
  assert.equal(out.result.outcome, 'published');
  assert.equal(w.state().calls.filter((c) => c.op === 'create').length, 1, 'only one create call');
  assert.ok(out.result.steps.some((s) => /reconciled after a failed\/timed-out response/.test(s.message)));
});

test('timeout after upload that actually succeeded: reconciled, not uploaded twice', async () => {
  const w = await writeWorld({ failures: [{ op: `upload:${ZIP_NAME}`, mode: 'timeout_after', times: 1 }] });
  const out = await runCli(w);
  assert.equal(out.status, 0, out.stderr + out.stdout);
  assert.equal(out.result.outcome, 'published');
  assert.equal(w.state().calls.filter((c) => c.op === `upload:${ZIP_NAME}`).length, 1);
});

test('timeout after publish that actually succeeded: reconciled as published', async () => {
  const w = await writeWorld({ failures: [{ op: 'publish', mode: 'timeout_after', times: 1 }] });
  const out = await runCli(w);
  assert.equal(out.status, 0, out.stderr + out.stdout);
  assert.equal(out.result.outcome, 'published');
  assert.equal(w.state().calls.filter((c) => c.op === 'publish').length, 1);
  assert.equal(w.state().latest, TAG);
});

test('timeout on publish that did NOT land: retried, and when it keeps failing the draft stays unpublished', async () => {
  const w = await writeWorld({ failures: [{ op: 'publish', mode: 'timeout_no_apply', times: 1 }] });
  const out = await runCli(w);
  assert.equal(out.status, 0, out.stderr + out.stdout);
  assert.equal(out.result.outcome, 'published');
  assert.equal(w.state().calls.filter((c) => c.op === 'publish').length, 2, 'one retry after the timeout that did not land');
  assert.equal(w.state().latest, TAG);
});

test('conflict (422 after the draft appeared): reconciled and continued instead of failing', async () => {
  const w = await writeWorld({ failures: [{ op: 'create', mode: '422_after', times: 1 }] });
  const out = await runCli(w);
  assert.equal(out.status, 0, out.stderr + out.stdout);
  assert.equal(out.result.outcome, 'published');
  assert.equal(w.state().calls.filter((c) => c.op === 'create').length, 1);
  assert.equal(w.state().latest, TAG);
});

// ---------------------------------------------------------------------------
// 403 / 401: no blind retry, redacted diagnostics, signed assets kept
// ---------------------------------------------------------------------------
test('403 on publish: not retried, diagnostics name target sha + branch moved, token redacted, old release kept', async () => {
  const w = await writeWorld({
    failures: [{ op: 'publish', mode: '403', times: 1, tokenInError: true }],
    state: baseState({ branchHeads: { 'onebot/v1': OTHER_SHA } }),
  });
  const out = await runCli(w);
  assert.equal(out.status, 1);
  assert.equal(out.result.ok, false);
  assert.equal(out.result.kind, 'permission');
  assert.equal(out.result.failedAt, 'publish');
  const st = w.state();
  assert.equal(st.calls.filter((c) => c.op === 'publish').length, 1, 'no retry on 403');
  assert.equal(st.latest, OLD_TAG, 'old release stays latest');
  const d = out.result.diagnostics;
  assert.equal(d.schema, 'alma-release-recovery-diagnostics/1');
  assert.equal(d.kind, 'permission');
  assert.equal(d.httpStatus, 403);
  assert.equal(d.targetSha, TARGET);
  assert.equal(d.branch, 'onebot/v1');
  assert.equal(d.branchHeadSha, OTHER_SHA);
  assert.equal(d.branchMoved, true);
  assert.equal(d.latestBefore, OLD_TAG);
  assert.equal(d.latestAfter, OLD_TAG);
  assert.equal(d.oldReleaseKept, true);
  assert.equal(d.releaseState.draft, true);
  assert.equal(d.keptAssets.length, 3);
  assert.ok(d.keptAssets.every((a) => fs.existsSync(a.path)));
  // redaction: the token echoed by gh must not reach stdout, stderr or the result
  assert.ok(!out.stdout.includes(FAKE_TOKEN), 'token leaked to stdout');
  assert.ok(!out.stderr.includes(FAKE_TOKEN), 'token leaked to stderr');
  assert.ok(!JSON.stringify(out.result).includes(FAKE_TOKEN), 'token leaked to result');
  assert.match(out.stderr, /branchMoved=true/);
});

test('403 when the branch did not move: branchMoved=false; 401 is also permission and not retried', async () => {
  const w1 = await writeWorld({ failures: [{ op: 'publish', mode: '403', times: 1 }] });
  const o1 = await runCli(w1);
  assert.equal(o1.status, 1);
  assert.equal(o1.result.diagnostics.branchMoved, false);
  assert.equal(o1.result.diagnostics.branchHeadSha, TARGET);

  const w2 = await writeWorld({ failures: [{ op: 'create', mode: '401', times: 1 }] });
  const o2 = await runCli(w2);
  assert.equal(o2.status, 1);
  assert.equal(o2.result.kind, 'permission');
  assert.equal(o2.result.diagnostics.httpStatus, 401);
  assert.equal(w2.state().calls.filter((c) => c.op === 'create').length, 1, 'no retry on 401');
  assert.equal(w2.state().latest, OLD_TAG);
});

// ---------------------------------------------------------------------------
// verify complete before publish (metadata + byte-for-byte readback)
// ---------------------------------------------------------------------------
test('pre-publish readback: draft bytes that differ from the local signed file block the publish', async () => {
  const w = await writeWorld({ scenario: { corruptReadback: ['latest.yml'] } });
  const out = await runCli(w);
  assert.equal(out.status, 1);
  assert.equal(out.result.kind, 'incomplete');
  assert.equal(out.result.failedAt, 'verify-complete');
  assert.match(out.result.diagnostics.message, /latest\.yml: readback sha256/);
  assert.equal(w.state().calls.filter((c) => c.op === 'publish').length, 0);
  assert.equal(w.state().latest, OLD_TAG);
  assert.equal(w.state().releases.find((x) => x.tag_name === TAG).draft, true);
});

test('verify hook refusal blocks publish: draft stays draft, old release kept', async () => {
  const w = await writeWorld();
  const { r } = await libRun(w, { verify: () => { throw new Error('feed verify: sha256 mismatch'); } });
  assert.equal(r.ok, false);
  assert.equal(r.kind, 'incomplete');
  assert.equal(w.state().calls.filter((c) => c.op === 'publish').length, 0);
  assert.equal(w.state().latest, OLD_TAG);
  assert.equal(w.state().releases.find((x) => x.tag_name === TAG).draft, true);
});

test('an unexpected extra asset in the draft blocks publish (verify-complete)', async () => {
  const draft = {
    id: 9, tag_name: TAG, name: `OneBot fork ${VERSION}`, body: '## OneBot fork release\n\nBuilt on official upstream.\n', draft: true, prerelease: false, target_commitish: TARGET,
    assets: [...remoteAssetsFromLocal(), { id: 999, name: 'extra.bin', size: 3, digest: `sha256:${sha256(Buffer.from('abc'))}`, _b64: Buffer.from('abc').toString('base64') }],
  };
  const w = await writeWorld({ state: baseState({ releases: [baseState().releases[0], draft] }) });
  const out = await runCli(w);
  assert.equal(out.status, 1);
  assert.equal(out.result.kind, 'incomplete');
  assert.match(out.result.diagnostics.message, /unexpected asset/);
  assert.equal(w.state().calls.filter((c) => c.op === 'publish').length, 0);
  assert.equal(w.state().latest, OLD_TAG);
});

// ---------------------------------------------------------------------------
// public verification after publish, bounded retries, rollback
// ---------------------------------------------------------------------------
test('public verification retries and passes on a later attempt (bounded)', async () => {
  let n = 0;
  const w = await writeWorld({
    override: { 'latest.yml': (st) => (st.latest === TAG ? (n++ === 0 ? Buffer.from('bad-first\n') : undefined) : undefined) },
  });
  const out = await runCli(w, ['--verify-retries', '2', '--verify-backoff-ms', '0']);
  assert.equal(out.status, 0, out.stderr + out.stdout);
  assert.equal(out.result.outcome, 'published');
  assert.equal(out.result.publicVerify.ok, true);
  assert.equal(out.result.publicVerify.attempts, 2);
  assert.equal(w.state().latest, TAG);
});

test('public verification failure after retries rolls back latest to the previous stable and stays red', async () => {
  const w = await writeWorld({
    override: { 'latest.yml': (st) => (st.latest === TAG ? Buffer.from('tampered-feed\n') : undefined) },
  });
  const out = await runCli(w, ['--verify-retries', '2', '--verify-backoff-ms', '0']);
  assert.equal(out.status, 1);
  assert.equal(out.result.ok, false);
  assert.equal(out.result.kind, 'post-verify-failed');
  assert.equal(out.result.failedAt, 'verify-public');
  assert.equal(out.result.publicVerify.ok, false);
  assert.equal(out.result.publicVerify.attempts, 3);
  assert.ok(out.result.publicVerify.problems.some((x) => /feed fetch/.test(x)), JSON.stringify(out.result.publicVerify.problems));
  assert.equal(out.result.rollback.attempted, true);
  assert.equal(out.result.rollback.ok, true);
  assert.equal(out.result.rollback.outcome, 'restored');
  assert.equal(out.result.rollback.restored.tag, OLD_TAG);
  assert.equal(out.result.rollback.reVerified.ok, true);
  const st = w.state();
  assert.equal(st.latest, OLD_TAG, 'previous stable restored as latest');
  const setLatest = st.calls.filter((c) => c.op === 'set-latest');
  assert.equal(setLatest.length, 1);
  assert.equal(setLatest[0].path, 'repos/BAXUIE/alma/releases/1');
  // nothing was deleted: the published release still exists, it is just not latest
  assert.ok(st.releases.find((r) => r.tag_name === TAG && r.draft === false));
  assert.equal(out.result.diagnostics.oldReleaseKept, true);
  assert.equal(out.result.diagnostics.rollback.ok, true);
  assert.match(out.stderr, /stage=verify-public kind=post-verify-failed/);
});

test('post-verify failure with no previous stable: rollback refused (nothing to restore), stays red', async () => {
  const w = await writeWorld({ state: baseState({ releases: [], latest: null }), override: { 'latest.yml': () => Buffer.from('bad\n') } });
  const out = await runCli(w);
  assert.equal(out.status, 1);
  assert.equal(out.result.kind, 'post-verify-failed');
  assert.equal(out.result.rollback.outcome, 'refused');
  assert.match(out.result.rollback.reason, /no trusted previous stable/);
  assert.equal(w.state().latest, TAG);
});

test("rollback-latest entry (for a later step's failure): restores the previous stable and is idempotent", async () => {
  const w = await writeWorld();
  const pub = await runCli(w);
  assert.equal(pub.status, 0, pub.stderr + pub.stdout);
  const stateFile = path.join(w.dir, 'result.json');
  const rb = await runRollbackCli(w, stateFile);
  assert.equal(rb.status, 0, rb.stderr + rb.stdout);
  assert.equal(rb.result.ok, true);
  assert.equal(rb.result.outcome, 'rolled-back');
  assert.equal(rb.result.rollback.outcome, 'restored');
  assert.equal(rb.result.rollback.restored.tag, OLD_TAG);
  assert.equal(w.state().latest, OLD_TAG);
  // idempotent: a second call reports already-rolled-back and writes nothing
  const before = w.state().calls.filter((c) => c.op === 'set-latest').length;
  const rb2 = await runRollbackCli(w, stateFile);
  assert.equal(rb2.status, 0, rb2.stderr + rb2.stdout);
  assert.equal(rb2.result.outcome, 'already-rolled-back');
  assert.equal(w.state().calls.filter((c) => c.op === 'set-latest').length, before, 'no second write');
});

test("rollback-latest refuses when latest is no longer this run's release (concurrent change)", async () => {
  const w = await writeWorld();
  const pub = await runCli(w);
  assert.equal(pub.status, 0, pub.stderr + pub.stdout);
  const st = w.state();
  st.releases.push({ id: 777, tag_name: 'v0.4.3156-onebot.6', name: 'other', body: '', draft: false, prerelease: false, target_commitish: OTHER_SHA, assets: [] });
  st.latest = 'v0.4.3156-onebot.6';
  fs.writeFileSync(w.statePath, JSON.stringify(st), 'utf8');
  const rb = await runRollbackCli(w, path.join(w.dir, 'result.json'));
  assert.equal(rb.status, 1);
  assert.equal(rb.result.kind, 'rollback-refused');
  assert.match(rb.result.rollback.reason, /concurrent change/);
  assert.equal(w.state().calls.filter((c) => c.op === 'set-latest').length, 0, 'no blind rollback');
  assert.equal(w.state().latest, 'v0.4.3156-onebot.6');
});

test('rollback-latest refuses when the previous stable changed since the snapshot (not trusted)', async () => {
  const w = await writeWorld();
  const pub = await runCli(w);
  assert.equal(pub.status, 0, pub.stderr + pub.stdout);
  const st = w.state();
  const old = st.releases.find((r) => r.id === 1);
  old.assets[0].size += 1;
  fs.writeFileSync(w.statePath, JSON.stringify(st), 'utf8');
  const rb = await runRollbackCli(w, path.join(w.dir, 'result.json'));
  assert.equal(rb.status, 1);
  assert.equal(rb.result.kind, 'rollback-refused');
  assert.match(rb.result.rollback.reason, /changed since the snapshot/);
  assert.equal(w.state().calls.filter((c) => c.op === 'set-latest').length, 0);
  assert.equal(w.state().latest, TAG);
});

test('rollback timeout that actually landed is reconciled (no blind second PATCH)', async () => {
  const w = await writeWorld();
  const pub = await runCli(w);
  assert.equal(pub.status, 0, pub.stderr + pub.stdout);
  fs.writeFileSync(path.join(w.dir, 'scenario.json'), JSON.stringify({ failures: [{ op: 'set-latest', mode: 'timeout_after', times: 1 }] }), 'utf8');
  const rb = await runRollbackCli(w, path.join(w.dir, 'result.json'));
  assert.equal(rb.status, 0, rb.stderr + rb.stdout);
  assert.equal(rb.result.outcome, 'rolled-back');
  assert.equal(w.state().calls.filter((c) => c.op === 'set-latest').length, 1);
  assert.equal(w.state().latest, OLD_TAG);
});

test("rollback permission failure (403) is not retried, stays red and leaves this run's release as latest", async () => {
  const w = await writeWorld();
  const pub = await runCli(w);
  assert.equal(pub.status, 0, pub.stderr + pub.stdout);
  fs.writeFileSync(path.join(w.dir, 'scenario.json'), JSON.stringify({ failures: [{ op: 'set-latest', mode: '403', times: 1, tokenInError: true }] }), 'utf8');
  const rb = await runRollbackCli(w, path.join(w.dir, 'result.json'));
  assert.equal(rb.status, 1);
  assert.equal(rb.result.kind, 'rollback-failed');
  assert.equal(rb.result.rollback.outcome, 'failed');
  assert.equal(w.state().calls.filter((c) => c.op === 'set-latest').length, 1, 'no retry on 403');
  assert.equal(w.state().latest, TAG);
  assert.ok(!rb.stdout.includes(FAKE_TOKEN), 'token leaked to stdout');
  assert.ok(!rb.stderr.includes(FAKE_TOKEN), 'token leaked to stderr');
});

test('rerun of an already published same version: already-published, no rollback, no writes', async () => {
  const w = await writeWorld();
  const first = await runCli(w);
  assert.equal(first.status, 0, first.stderr + first.stdout);
  const writesBefore = w.state().calls.filter((c) => c.method !== 'GET').length;
  const again = await runCli(w);
  assert.equal(again.status, 0, again.stderr + again.stdout);
  assert.equal(again.result.outcome, 'already-published');
  assert.equal(w.state().calls.filter((c) => c.method !== 'GET').length, writesBefore, 'no writes on the rerun');
  assert.equal(w.state().latest, TAG);
  assert.equal(again.result.rollback, undefined);
});

test('rollback restored but the public feed re-verification fails: red light with restored-unverified evidence', async () => {
  const w = await writeWorld({ override: { 'latest.yml': () => Buffer.from('always-bad-feed') } });
  const out = await runCli(w);
  assert.equal(out.status, 1);
  assert.equal(out.result.kind, 'post-verify-failed');
  assert.equal(out.result.rollback.outcome, 'restored-unverified');
  assert.equal(out.result.rollback.ok, false);
  assert.match(out.result.rollback.reason, /re-verification failed/);
  assert.equal(w.state().latest, OLD_TAG, 'the latest flag was still restored');
});

test('rollback-latest refuses a state that did not publish (e.g. already-published state)', async () => {
  const rel = { id: 7, tag_name: TAG, name: `OneBot fork ${VERSION}`, body: 'b', draft: false, prerelease: false, target_commitish: TARGET, assets: remoteAssetsFromLocal() };
  const w = await writeWorld({ state: baseState({ releases: [rel], latest: TAG }) });
  const pub = await runCli(w);
  assert.equal(pub.status, 0, pub.stderr + pub.stdout);
  assert.equal(pub.result.outcome, 'already-published');
  const rb = await runRollbackCli(w, path.join(w.dir, 'result.json'));
  assert.equal(rb.status, 1);
  assert.equal(rb.result.kind, 'bad-state');
  assert.equal(w.state().calls.filter((c) => c.op === 'set-latest').length, 0);
});

// ---------------------------------------------------------------------------
// direct-call interface from the step environment
// ---------------------------------------------------------------------------
test('env defaults: the CLI publishes with only the workflow step env (TAG/VERSION/GITHUB_SHA/GITHUB_REPOSITORY/ALMA_UPDATE_PUBKEY/FEED_BASE)', async () => {
  const w = await writeWorld();
  const env = {
    ...process.env,
    GITHUB_REPOSITORY: REPO,
    GITHUB_SHA: TARGET,
    TAG,
    VERSION,
    GITHUB_REF_NAME: 'onebot/v1',
    GH_TOKEN: TOKEN,
    ALMA_UPDATE_PUBKEY: PUB_B64,
    FEED_BASE: w.feedBase,
    FAKE_GH_DIR: w.dir,
    RELEASE_RECOVERY_GH: w.fakeGh,
  };
  const r = await new Promise((resolve) => {
    const child = spawn(process.execPath, [script, 'publish-stable', '--notes-file', w.notesPath, '--allow-local-http', '--backoff-base-ms', '0', '--verify-retries', '0', '--verify-backoff-ms', '0'], {
      cwd: w.dir, env, windowsHide: true,
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('close', (code) => resolve({ status: code, stdout, stderr }));
  });
  const line = r.stdout.split(/\r?\n/).find((l) => l.startsWith('RELEASE_RECOVERY_RESULT '));
  assert.ok(line, r.stderr);
  const res = JSON.parse(line.slice('RELEASE_RECOVERY_RESULT '.length));
  assert.equal(res.ok, true, JSON.stringify(res.diagnostics));
  assert.equal(res.outcome, 'published');
  assert.equal(w.state().latest, TAG);
  assert.equal(w.state().calls.find((c) => c.op === 'create').body.target_commitish, TARGET);
});

// ---------------------------------------------------------------------------
// unit pieces
// ---------------------------------------------------------------------------
test('redact() strips gh tokens, bearer headers and provided secret values', () => {
  const token = `gh${'p'}_${'C'.repeat(30)}`;
  assert.ok(!redact(`Authorization: token ${token}`, []).includes(token));
  assert.ok(!redact('Authorization: Bearer abcdefghijklmnopqrst', []).includes('abcdefghijklmnop'));
  assert.equal(redact(`value is ${TOKEN} end`, [TOKEN]), 'value is *** end');
  assert.ok(!redact(`x-access-token:${'D'.repeat(20)}@github.com`, []).includes('D'.repeat(20)));
  assert.equal(redact('nothing secret'), 'nothing secret');
});

test('classifyGhResult() distinguishes permission / transient / not-found / error', () => {
  const mk = (o) => ({ status: 1, stdout: '', stderr: '', timedOut: false, error: null, ...o });
  assert.equal(classifyGhResult(mk({ stderr: 'gh: Resource not accessible by integration (HTTP 403)' })).kind, 'permission');
  assert.equal(classifyGhResult(mk({ stderr: 'gh: Resource not accessible by integration (HTTP 403)' })).transient, false);
  assert.equal(classifyGhResult(mk({ stderr: 'gh: Server Error (HTTP 502)' })).transient, true);
  assert.equal(classifyGhResult(mk({ timedOut: true, status: null })).transient, true);
  assert.equal(classifyGhResult(mk({ stderr: 'error connecting to api.github.com: dial tcp: i/o timeout' })).transient, true);
  assert.equal(classifyGhResult(mk({ stderr: 'gh: Not Found (HTTP 404)' })).kind, 'not-found');
  assert.equal(classifyGhResult(mk({ stderr: 'gh: Validation Failed (HTTP 422)' })).kind, 'conflict');
  assert.equal(classifyGhResult(mk({ status: 0, stderr: '' })).ok, true);
});

test('missing trusted public key is refused before any write (no draft, no upload, no publish)', async () => {
  const w = await writeWorld();
  const { r } = await libRun(w, { publicKey: '' , env: { ...process.env, FAKE_GH_DIR: w.dir, GH_TOKEN: TOKEN } });
  assert.equal(r.ok, false);
  assert.equal(r.kind, 'bad-input');
  assert.equal(w.state().calls.length, 0, 'no API call made without the public key');
  assert.equal(w.state().latest, OLD_TAG);
});

test('input validation refuses a non-sha target or mismatched tag before any API call', async () => {
  const w = await writeWorld();
  const { r: r1 } = await libRun(w, { targetSha: 'not-a-sha' });
  assert.equal(r1.ok, false);
  assert.equal(r1.kind, 'bad-input');
  const { r: r2 } = await libRun(w, { tag: 'v9.9.9-onebot.6' });
  assert.equal(r2.ok, false);
  assert.equal(r2.kind, 'bad-input');
  assert.equal(w.state().calls.length, 0, 'no API call made on bad input');
});
