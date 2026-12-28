#!/usr/bin/env node
// Offline tests for the post-release acceptance script and its workflow.
//
//   node --test .github/onebot/release-accept.test.mjs
//
// No network and no external dependencies: a local HTTP server plays GitHub
// (latest release JSON, the /releases/latest/download/ 302 redirects and the
// release assets), and two tiny Node scripts stand in for `gh` / `git` via the
// RELEASE_ACCEPT_GH / RELEASE_ACCEPT_GIT test seam.  Every case runs the real
// release-accept.mjs against a world that is valid unless the case breaks one
// thing — positive and negative.
import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..', '..');
const script = path.join(here, 'release-accept.mjs');
const wfPath = path.join(repoRoot, '.github', 'workflows', 'release-acceptance.yml');
const wfText = fs.readFileSync(wfPath, 'utf8');

const REPO = 'BAXUIE/alma';
const WORKFLOW_PATH = '.github/workflows/onebot-release.yml';
const HEAD_SHA = '4e21379760bd2c97d8e428f0410fa85990936a7b';
const UPSTREAM_SHA = 'bf8699dc3738b74055679c3da3c3a168c9769fbb';
const UPSTREAM_TAG = 'v0.4.3154';
const VERSION = '0.4.3154-onebot.6';
const TAG = `v${VERSION}`;
const RUN_ID = 52197245375;
const RUN_ATTEMPT = 1;

// ---------------------------------------------------------------------------
// zip writer (store method, CRC-32) so the fixture zip is a real zip
// ---------------------------------------------------------------------------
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
function makeZip(entries) {
  const chunks = [];
  const central = [];
  let offset = 0;
  for (const e of entries) {
    const nameBuf = Buffer.from(e.name, 'utf8');
    const data = e.data ?? Buffer.alloc(0);
    const crc = crc32(data);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(0, 6);
    lh.writeUInt16LE(0, 8);
    lh.writeUInt16LE(0, 10);
    lh.writeUInt16LE(0x21, 12);
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(data.length, 18);
    lh.writeUInt32LE(data.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    lh.writeUInt16LE(0, 28);
    chunks.push(lh, nameBuf, data);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(0, 8);
    ch.writeUInt16LE(0, 10);
    ch.writeUInt16LE(0, 12);
    ch.writeUInt16LE(0x21, 14);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(data.length, 20);
    ch.writeUInt32LE(data.length, 24);
    ch.writeUInt16LE(nameBuf.length, 28);
    ch.writeUInt16LE(0, 30);
    ch.writeUInt16LE(0, 32);
    ch.writeUInt16LE(0, 34);
    ch.writeUInt16LE(0, 36);
    ch.writeUInt32LE(e.name.endsWith('/') ? 0x10 : 0, 38);
    ch.writeUInt32LE(offset, 42);
    central.push(ch, nameBuf);
    offset += lh.length + nameBuf.length + data.length;
  }
  const cd = Buffer.concat(central);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...chunks, cd, eocd]);
}

const sha256hex = (b) => crypto.createHash('sha256').update(b).digest('hex');
const sha512 = (b) => crypto.createHash('sha512').update(b).digest();

// ---------------------------------------------------------------------------
// fixture world
// ---------------------------------------------------------------------------
function appEntries({ version, feedBase, publicKey }) {
  return [
    ['Alma/', Buffer.alloc(0)],
    ['Alma/Alma.exe', Buffer.from('MZ fake Alma.exe onebot.enabled OneBot v11')],
    [
      'Alma/app-update.yml',
      Buffer.from(
        "# Written by cmd/almapack: the native app's update feed (see PACKAGING.md).\n" +
          'provider: generic\n' +
          `url: '${feedBase}'\n` +
          'channel: latest\n' +
          'product: alma-native-onebot\n' +
          'source: fork\n' +
          `publicKey: ${publicKey}\n`,
      ),
    ],
    ['Alma/alma-screen.exe', Buffer.from('screen')],
    ['Alma/alma-server/VERSION', Buffer.from(`alma-server ${version}\nnode v22.24.0\nabi 127\nplatform windows/amd64\n`)],
    ['Alma/alma-server/runtime/alma-server.exe', Buffer.from('runtime')],
    [
      'Alma/alma-server/lib/server.mjs',
      Buffer.from(
        `#!/usr/bin/env node\n// alma-version: ${version}\n` +
          'const platforms=["telegram","discord","feishu","lark","dingtalk","weixin","onebot"];\n',
      ),
    ],
    ['Alma/alma-server/go/alma-server.exe', Buffer.from('... /api/onebot/status ... onebot-media ... OneBot ...')],
    ['Alma/alma-server/resources/web/index.html', Buffer.from('<html></html>')],
    ['Alma/alma-server/lib/worker.worker.js', Buffer.from('worker')],
  ];
}

function buildWorld(base, opts = {}) {
  const keys = crypto.generateKeyPairSync('ed25519');
  const pubRaw = keys.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
  const pubB64 = pubRaw.toString('base64');
  const version = opts.version ?? VERSION;
  const tag = `v${version}`;
  const upstreamTag = opts.upstreamTag ?? UPSTREAM_TAG;
  const upstreamSha = opts.upstreamSha ?? UPSTREAM_SHA;
  const headSha = opts.headSha ?? HEAD_SHA;
  const runId = opts.runId ?? RUN_ID;
  const runAttempt = opts.runAttempt ?? RUN_ATTEMPT;
  const feedBase = `${base}/${REPO}/releases/latest/download/`;

  let entries = appEntries({ version, feedBase, publicKey: pubB64 });
  if (opts.mutateEntries) entries = opts.mutateEntries(entries, { version, feedBase, publicKey: pubB64 }) || entries;
  const zipBuf = makeZip(entries.map(([name, data]) => ({ name, data })));
  const zipSha256 = sha256hex(zipBuf);
  const zipSha512 = sha512(zipBuf);
  const zipName = `alma-${version}-win-x64.zip`;
  const signature = opts.signature ?? crypto.sign(null, zipSha512, keys.privateKey).toString('base64');
  const feedText = opts.feedText ?? [
    `version: ${version}`,
    'product: alma-native-onebot',
    'files:',
    `  - url: ${zipName}`,
    `    sha512: ${zipSha512.toString('base64')}`,
    `    size: ${zipBuf.length}`,
    `    signature: ${signature}`,
    `path: ${zipName}`,
    `sha512: ${zipSha512.toString('base64')}`,
    "releaseDate: '2026-12-28T01:02:46.320Z'",
    '',
  ].join('\n');
  const feedBuf = Buffer.from(feedText, 'utf8');
  const feedSha256 = sha256hex(feedBuf);
  const sumsText = opts.sumsText ?? `${zipSha256}  ${zipName}\n${feedSha256}  latest.yml\n`;
  const sumsBuf = Buffer.from(sumsText, 'utf8');

  const release = {
    id: 1,
    tag_name: tag,
    name: `OneBot fork ${version}`,
    draft: false,
    prerelease: false,
    target_commitish: headSha,
    published_at: '2026-12-28T01:04:33Z',
    body:
      `## OneBot fork release ${version}\n\nBuilt on official upstream \`${upstreamTag}\` (\`${upstreamSha}\`) with the pinned\n` +
      'OneBot patch series, verified tree `f9596cd49bc7f8295786726070260e51f111e815`.\n',
    assets: [
      { name: zipName, size: zipBuf.length },
      { name: 'latest.yml', size: feedBuf.length },
      { name: 'SHA256SUMS.txt', size: sumsBuf.length },
    ],
  };
  if (opts.mutateRelease) opts.mutateRelease(release, { version, tag, upstreamTag, upstreamSha, headSha, zipBuf, feedBuf, sumsBuf });

  const evidence = {
    schemaVersion: 1,
    runId: String(runId),
    runAttempt,
    headSha,
    upstreamTag,
    upstreamSha,
    version,
    channel: 'stable',
    decision: 'published',
    reason: 'signed stable release published as latest',
  };
  if (opts.mutateEvidence) opts.mutateEvidence(evidence);

  const run = {
    id: runId,
    run_attempt: runAttempt,
    name: 'OneBot fork · candidate build',
    path: WORKFLOW_PATH,
    event: 'workflow_dispatch',
    status: 'completed',
    conclusion: 'success',
    head_branch: 'onebot/v1',
    head_sha: headSha,
    html_url: `https://github.com/${REPO}/actions/runs/${runId}`,
    repository: { full_name: REPO },
    head_repository: { full_name: REPO },
  };
  if (opts.mutateRun) opts.mutateRun(run);

  const world = {
    base,
    pubB64,
    runId,
    runAttempt,
    run,
    release,
    latest: release,
    files: { [zipName]: zipBuf, 'latest.yml': feedBuf, 'SHA256SUMS.txt': sumsBuf },
    artifacts: { total_count: 1, artifacts: [{ id: 9, name: `release-evidence-${runId}-${runAttempt}`, expired: false, size_in_bytes: 120 }] },
    evidence,
    seriesManifest: { patchBaseVersion: '0.4.3142', patchVersion: '0.4.3142-onebot.6' },
    lsRemote: `${upstreamSha}\trefs/tags/${upstreamTag}\n`,
    jobs: [],
  };
  if (opts.mutateWorld) opts.mutateWorld(world);
  return world;
}

async function startWorld(opts = {}) {
  const state = {};
  const server = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    const p = u.pathname;
    if (p === `/repos/${REPO}/releases/latest`) {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(state.latest));
      return;
    }
    let m = new RegExp(`^/${REPO}/releases/latest/download/(.+)$`).exec(p);
    if (m) {
      const target = state.redirectTag ?? state.latest.tag_name;
      res.writeHead(302, { location: `${state.base}/${REPO}/releases/download/${target}/${m[1]}` });
      res.end();
      return;
    }
    m = new RegExp(`^/${REPO}/releases/download/([^/]+)/(.+)$`).exec(p);
    if (m) {
      const body = state.files[m[2]];
      if (!body) {
        res.writeHead(404);
        res.end('not found');
        return;
      }
      res.writeHead(200, { 'content-length': body.length });
      res.end(body);
      return;
    }
    res.writeHead(404);
    res.end('not found');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const world = buildWorld(base, opts);
  Object.assign(state, world, { base });
  return {
    base,
    state,
    close: () => {
      if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
      return new Promise((resolve) => server.close(resolve));
    },
  };
}

// ---------------------------------------------------------------------------
// fake gh / git (Node scripts; the script runs them via RELEASE_ACCEPT_*)
// ---------------------------------------------------------------------------
const FAKE_GH = `import fs from 'node:fs';
import path from 'node:path';
const dir = process.env.FAKE_DIR;
const args = process.argv.slice(2);
fs.appendFileSync(path.join(dir, 'gh-calls.log'), args.join(' ') + '\\n');
const read = (f) => fs.readFileSync(path.join(dir, f), 'utf8');
if (args[0] === 'api') {
  const ep = args[1];
  if (/\\/releases\\?per_page=100$/.test(ep)) { process.stdout.write(read('releases-list.json')); process.exit(0); }
  if (/\\/releases\\/tags\\//.test(ep)) { process.stdout.write(read('release-by-tag.json')); process.exit(0); }
  if (/\\/contents\\/\\.github\\/onebot\\/series-manifest\\.json\\?ref=/.test(ep)) { process.stdout.write(read('series-manifest.json')); process.exit(0); }
  if (/\\/actions\\/runs\\/\\d+\\/artifacts\\?per_page=100$/.test(ep)) { process.stdout.write(read('artifacts.json')); process.exit(0); }
  if (/\\/actions\\/runs\\/\\d+\\/jobs\\?per_page=100$/.test(ep)) { process.stdout.write(read('jobs.json')); process.exit(0); }
  if (/\\/actions\\/variables\\/ALMA_UPDATE_PUBKEY$/.test(ep)) { process.stdout.write(read('pubkey.txt')); process.exit(0); }
}
if (args[0] === 'run' && args[1] === 'download') {
  const name = args[args.indexOf('--name') + 1];
  const out = args[args.indexOf('--dir') + 1];
  const src = path.join(dir, 'evidence-artifact', name, 'evidence.json');
  if (!fs.existsSync(src)) { process.stderr.write('artifact not found: ' + name); process.exit(1); }
  fs.mkdirSync(out, { recursive: true });
  fs.copyFileSync(src, path.join(out, 'evidence.json'));
  process.exit(0);
}
process.stderr.write('fake gh: unhandled: ' + args.join(' ') + '\\n');
process.exit(2);
`;
const FAKE_GIT = `import fs from 'node:fs';
import path from 'node:path';
const dir = process.env.FAKE_DIR;
const args = process.argv.slice(2);
fs.appendFileSync(path.join(dir, 'git-calls.log'), args.join(' ') + '\\n');
if (args[0] === 'ls-remote') { process.stdout.write(fs.readFileSync(path.join(dir, 'ls-remote.txt'), 'utf8')); process.exit(0); }
process.stderr.write('fake git: unhandled: ' + args.join(' ') + '\\n');
process.exit(2);
`;

const createdDirs = [];
after(() => {
  for (const d of createdDirs) {
    try {
      fs.rmSync(d, { recursive: true, force: true });
    } catch {
      /* best effort */
    }
  }
});

function makeFixture(world, opts = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'release-accept-test-'));
  createdDirs.push(dir);
  const write = (name, data) => fs.writeFileSync(path.join(dir, name), typeof data === 'string' ? data : JSON.stringify(data));
  write('run.json', world.run);
  write('releases-list.json', world.releasesList ?? [world.release]);
  write('release-by-tag.json', world.release);
  write('series-manifest.json', world.seriesManifest);
  write('artifacts.json', world.artifacts);
  write('jobs.json', { jobs: world.jobs ?? [] });
  write('ls-remote.txt', world.lsRemote);
  write('pubkey.txt', world.pubB64);
  if (opts.evidence !== false) {
    const evDir = path.join(dir, 'evidence-artifact', `release-evidence-${world.runId}-${world.runAttempt}`);
    fs.mkdirSync(evDir, { recursive: true });
    fs.writeFileSync(path.join(evDir, 'evidence.json'), opts.evidenceText ?? JSON.stringify(world.evidence));
  }
  write('fake-gh.mjs', FAKE_GH);
  write('fake-git.mjs', FAKE_GIT);
  return dir;
}

function runAccept(world, base, dir, opts = {}) {
  const args = [
    script,
    '--trusted', path.join(dir, 'run.json'),
    '--run', String(world.runId),
    '--repo', REPO,
    '--default-branch', 'onebot/v1',
    '--workflow', WORKFLOW_PATH,
    '--web-base', base,
    '--api-base', base,
    '--allow-local-http',
    '--work-dir', path.join(dir, 'work'),
    '--step-summary', path.join(dir, 'summary.md'),
    '--json-out', path.join(dir, 'verdict.json'),
    ...(opts.args ?? []),
  ];
  const env = {
    ...process.env,
    ALMA_UPDATE_PUBKEY: world.pubB64,
    FAKE_DIR: dir,
    RELEASE_ACCEPT_GH: path.join(dir, 'fake-gh.mjs'),
    RELEASE_ACCEPT_GIT: path.join(dir, 'fake-git.mjs'),
    ...(opts.env ?? {}),
  };
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args, { env, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('error', reject);
    child.on('close', (code) => {
      const summaryPath = path.join(dir, 'summary.md');
      const verdictPath = path.join(dir, 'verdict.json');
      const summary = fs.existsSync(summaryPath) ? fs.readFileSync(summaryPath, 'utf8') : '';
      const verdict = fs.existsSync(verdictPath) ? JSON.parse(fs.readFileSync(verdictPath, 'utf8')) : null;
      resolve({ status: code, stdout, stderr, summary, verdict });
    });
  });
}

async function withWorld(opts, fn) {
  const w = await startWorld(opts);
  try {
    return await fn(w);
  } finally {
    await w.close();
  }
}

// ---------------------------------------------------------------------------
// 1. positive
// ---------------------------------------------------------------------------
test('positive: a published release passes every public check and is accepted', async () => {
  await withWorld({}, async (w) => {
    const dir = makeFixture(w.state);
    const r = await runAccept(w.state, w.base, dir);
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`);
    assert.equal(r.verdict.state, 'success');
    assert.match(r.summary, /Verdict: ✅ SUCCESS/);
    assert.match(r.summary, /expected version \| `0\.4\.3154-onebot\.6` \(release `v0\.4\.3154-onebot\.6`\)/);
    assert.match(r.summary, /expected upstream \| `v0\.4\.3154` = `bf8699dc/);
    assert.match(r.stdout, /\[PASS\] feed signature/);
    assert.match(r.stdout, /\[PASS\] OneBot evidence/);
    assert.match(r.stdout, /\[PASS\] latest redirect names this run's release/);
    assert.match(r.stdout, /\[PASS\] zip length/);
    assert.match(r.stdout, /\[PASS\] zip sha256 is the pinned one/);
    assert.match(r.stdout, /\[PASS\] upstream tag resolves to the sha/);
  });
});

// ---------------------------------------------------------------------------
// 2. the trusted completed run guard
// ---------------------------------------------------------------------------
test('guard: an untrusted run is refused before anything else', async () => {
  const cases = [
    ['other repository', { mutateRun: (r) => { r.repository.full_name = 'attacker/alma'; } }],
    ['fork head repository', { mutateRun: (r) => { r.head_repository.full_name = 'attacker/alma'; } }],
    ['another workflow', { mutateRun: (r) => { r.path = '.github/workflows/other.yml'; } }],
    ['another branch', { mutateRun: (r) => { r.head_branch = 'main'; } }],
    ['push event', { mutateRun: (r) => { r.event = 'push'; } }],
    ['not completed', { mutateRun: (r) => { r.status = 'in_progress'; } }],
  ];
  for (const [name, opts] of cases) {
    await withWorld(opts, async (w) => {
      const dir = makeFixture(w.state);
      const r = await runAccept(w.state, w.base, dir);
      assert.equal(r.status, 1, `${name}: expected refusal`);
      assert.equal(r.verdict.state, 'invalid', name);
      assert.match(r.summary, /Verdict: ❌ REJECTED/, name);
      assert.equal(r.verdict.checks.filter((c) => !c.ok).length > 0, true, name);
    });
  }
});

// ---------------------------------------------------------------------------
// 3. conclusion classification: failure / cancelled / skipped / success
// ---------------------------------------------------------------------------
test('classify: failure and cancelled are a red light, skipped is a clean skip', async () => {
  await withWorld({ mutateRun: (r) => { r.conclusion = 'failure'; } }, async (w) => {
    const dir = makeFixture(w.state);
    w.state.jobs = [{ name: 'Windows build · candidate bundle', conclusion: 'failure' }];
    fs.writeFileSync(path.join(dir, 'jobs.json'), JSON.stringify({ jobs: w.state.jobs }));
    const r = await runAccept(w.state, w.base, dir);
    assert.equal(r.status, 1);
    assert.equal(r.verdict.state, 'failure');
    assert.match(r.summary, /Verdict: ❌ FAILURE/);
    assert.match(r.summary, /Windows build/);
    assert.match(r.summary, /nothing published by this run is accepted/);
  });
  await withWorld({ mutateRun: (r) => { r.conclusion = 'cancelled'; } }, async (w) => {
    const dir = makeFixture(w.state);
    const r = await runAccept(w.state, w.base, dir);
    assert.equal(r.status, 1);
    assert.equal(r.verdict.state, 'cancelled');
    assert.match(r.summary, /Verdict: ⛔ CANCELLED/);
  });
  await withWorld({ mutateRun: (r) => { r.conclusion = 'skipped'; } }, async (w) => {
    const dir = makeFixture(w.state);
    const r = await runAccept(w.state, w.base, dir);
    assert.equal(r.status, 0);
    assert.equal(r.verdict.state, 'skipped');
    assert.match(r.summary, /Verdict: ⏭️ SKIPPED/);
  });
});

// ---------------------------------------------------------------------------
// 4. evidence contract: strict validation, missing is refused
// ---------------------------------------------------------------------------
test('evidence: missing artifact is refused (red)', async () => {
  await withWorld({}, async (w) => {
    w.state.artifacts = { total_count: 0, artifacts: [] };
    const dir = makeFixture(w.state);
    const r = await runAccept(w.state, w.base, dir);
    assert.equal(r.status, 1);
    assert.equal(r.verdict.state, 'failure');
    assert.match(r.stdout, /\[FAIL\] evidence artifact — release-evidence-52197245375-1 is missing/);
    assert.match(r.summary, /Verdict: ❌ FAILURE/);
  });
});

test('evidence: strict field validation refuses malformed evidence', async () => {
  const cases = [
    ['schemaVersion', (e) => { e.schemaVersion = 2; }],
    ['runId not a string', (e) => { e.runId = 52197245375; }],
    ['runId of another run', (e) => { e.runId = '1'; }],
    ['runAttempt as string', (e) => { e.runAttempt = '1'; }],
    ['runAttempt mismatch', (e) => { e.runAttempt = 2; }],
    ['headSha mismatch', (e) => { e.headSha = 'c'.repeat(40); }],
    ['upstreamTag not vX.Y.Z', (e) => { e.upstreamTag = '0.4.3154'; }],
    ['version with leading v', (e) => { e.version = 'v0.4.3154-onebot.6'; }],
    ['version not derived from upstream', (e) => { e.version = '0.4.9999-onebot.6'; }],
    ['unknown decision', (e) => { e.decision = 'ok'; }],
    ['decision/channel mismatch', (e) => { e.channel = 'candidate'; }],
    ['empty reason', (e) => { e.reason = '   '; }],
  ];
  for (const [name, mutate] of cases) {
    await withWorld({ mutateEvidence: mutate }, async (w) => {
      const dir = makeFixture(w.state);
      const r = await runAccept(w.state, w.base, dir);
      assert.equal(r.status, 1, `${name}: expected refusal`);
      assert.equal(r.verdict.state, 'failure', name);
      assert.match(r.summary, /Verdict: ❌ FAILURE/, name);
    });
  }
});

test('evidence: candidate / draft / active decisions are SKIPPED, not success', async () => {
  for (const [decision, channel, label] of [
    ['candidate', 'candidate', /Verdict: ⏭️ SKIPPED/],
    ['draft', 'draft', /Verdict: ⏭️ SKIPPED/],
    ['active', 'stable', /Verdict: ⏭️ SKIPPED/],
  ]) {
    await withWorld({ mutateEvidence: (e) => { e.decision = decision; e.channel = channel; } }, async (w) => {
      const dir = makeFixture(w.state);
      const r = await runAccept(w.state, w.base, dir);
      assert.equal(r.status, 0, `${decision}: ${r.stdout}${r.stderr}`);
      assert.equal(r.verdict.state, 'skipped', decision);
      assert.match(r.summary, label, decision);
      assert.doesNotMatch(r.summary, /Verdict: ✅ SUCCESS/, decision);
    });
  }
});

// ---------------------------------------------------------------------------
// 5. the expected version / upstream is pinned to this run, not to "latest"
// ---------------------------------------------------------------------------
test('pinning: a release for another commit does not satisfy this run', async () => {
  await withWorld({ mutateRelease: (rel) => { rel.target_commitish = 'd'.repeat(40); } }, async (w) => {
    const dir = makeFixture(w.state);
    const r = await runAccept(w.state, w.base, dir);
    assert.equal(r.status, 1);
    assert.equal(r.verdict.state, 'failure');
    assert.match(r.stdout, /no published release targets the run head/);
  });
});

test('pinning: /releases/latest serving a different version is refused', async () => {
  await withWorld(
    {
      mutateWorld: (w) => {
        const other = JSON.parse(JSON.stringify(w.release));
        other.tag_name = 'v0.4.9999-onebot.6';
        other.name = 'OneBot fork 0.4.9999-onebot.6';
        other.target_commitish = 'e'.repeat(40);
        w.latest = other;
      },
    },
    async (w) => {
      const dir = makeFixture(w.state);
      const r = await runAccept(w.state, w.base, dir);
      assert.equal(r.status, 1);
      assert.match(r.stdout, /latest redirect names this run's release|latest feed version|releases\/latest/);
    },
  );
});

test('pinning: the latest redirect must name v<expected version>', async () => {
  await withWorld({ mutateWorld: (w) => { w.redirectTag = 'v0.4.3154-onebot.7'; } }, async (w) => {
    const dir = makeFixture(w.state);
    const r = await runAccept(w.state, w.base, dir);
    assert.equal(r.status, 1);
    assert.match(r.stdout, /\[FAIL\] latest redirect names this run's release/);
  });
});

test('pinning: release notes must name the evidence upstream sha', async () => {
  await withWorld({ mutateRelease: (rel) => { rel.body = rel.body.replace(UPSTREAM_SHA, 'f'.repeat(40)); } }, async (w) => {
    const dir = makeFixture(w.state);
    const r = await runAccept(w.state, w.base, dir);
    assert.equal(r.status, 1);
    assert.match(r.stdout, /upstream agrees with evidence/);
  });
});

test('pinning: the upstream tag must still resolve to that sha (ls-remote)', async () => {
  await withWorld({ mutateWorld: (w) => { w.lsRemote = `${'1'.repeat(40)}\trefs/tags/${UPSTREAM_TAG}\n`; } }, async (w) => {
    const dir = makeFixture(w.state);
    const r = await runAccept(w.state, w.base, dir);
    assert.equal(r.status, 1);
    assert.match(r.stdout, /upstream tag resolves to the sha/);
  });
});

test('pinning: the series manifest must turn that upstream into the release tag', async () => {
  await withWorld({ mutateWorld: (w) => { w.seriesManifest = { patchBaseVersion: '0.4.3142', patchVersion: '0.4.3142-onebot.7' }; } }, async (w) => {
    const dir = makeFixture(w.state);
    const r = await runAccept(w.state, w.base, dir);
    assert.equal(r.status, 1);
    assert.match(r.stdout, /expected version for this upstream/);
  });
});

// ---------------------------------------------------------------------------
// 6. the bytes: length, hashes, signature, package
// ---------------------------------------------------------------------------
test('bytes: a tampered zip (sha512 differs from the feed) is refused', async () => {
  await withWorld(
    {
      mutateWorld: (w) => {
        // swap the zip bytes after the feed signed them: same name, different content
        const name = `alma-${VERSION}-win-x64.zip`;
        const orig = w.files[name];
        w.files[name] = Buffer.concat([orig, Buffer.from('x')]);
      },
    },
    async (w) => {
      const dir = makeFixture(w.state);
      const r = await runAccept(w.state, w.base, dir);
      assert.equal(r.status, 1);
      assert.match(r.stdout, /zip length|zip sha256|zip sha512/);
    },
  );
});

test('bytes: a signature made by another key is refused', async () => {
  await withWorld(
    {
      mutateWorld: (w) => {
        const zipName = `alma-${VERSION}-win-x64.zip`;
        const zipBuf = w.files[zipName];
        const other = crypto.generateKeyPairSync('ed25519');
        const sig = crypto.sign(null, sha512(zipBuf), other.privateKey).toString('base64');
        const feed = Buffer.from(w.files['latest.yml'].toString('utf8').replace(/signature: .+/, `signature: ${sig}`), 'utf8');
        w.files['latest.yml'] = feed;
        w.files['SHA256SUMS.txt'] = Buffer.from(`${sha256hex(zipBuf)}  ${zipName}
${sha256hex(feed)}  latest.yml
`);
        w.release.assets = w.release.assets.map((a) =>
          a.name === 'latest.yml'
            ? { ...a, size: feed.length }
            : a.name === 'SHA256SUMS.txt'
              ? { ...a, size: w.files['SHA256SUMS.txt'].length }
              : a,
        );
        w.latest = w.release;
      },
    },
    async (w) => {
      const dir = makeFixture(w.state);
      const r = await runAccept(w.state, w.base, dir);
      assert.equal(r.status, 1);
      assert.match(r.stdout, /\[FAIL\] feed signature/);
    },
  );
});

test('bytes: SHA256SUMS.txt must pin the zip', async () => {
  await withWorld({ mutateWorld: (w) => { w.files['SHA256SUMS.txt'] = Buffer.from(`${'0'.repeat(64)}  alma-${VERSION}-win-x64.zip\n${sha256hex(w.files['latest.yml'])}  latest.yml\n`); } }, async (w) => {
    const dir = makeFixture(w.state);
    const r = await runAccept(w.state, w.base, dir);
    assert.equal(r.status, 1);
    assert.match(r.stdout, /zip sha256 is the pinned one/);
  });
});

test('package: VERSION stamp, OneBot evidence and app-update.yml are checked', async () => {
  const cases = [
    ['VERSION stamp', (entries) => entries.map(([n, d]) => (n === 'Alma/alma-server/VERSION' ? [n, Buffer.from('alma-server 0.4.3000-onebot.1\nplatform windows/amd64\n')] : [n, d])), /package VERSION stamp/],
    ['OneBot marker', (entries) => entries.map(([n, d]) => (n === 'Alma/alma-server/lib/server.mjs' ? [n, Buffer.from(d.toString().replace('"onebot"', '"other"'))] : [n, d])), /OneBot evidence/],
    ['app-update publicKey', (entries) => entries.map(([n, d]) => (n === 'Alma/app-update.yml' ? [n, Buffer.from(d.toString().replace(/publicKey: .+/, 'publicKey: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='))] : [n, d])), /app-update\.yml in package/],
    ['app-update url', (entries) => entries.map(([n, d]) => (n === 'Alma/app-update.yml' ? [n, Buffer.from(d.toString().replace(/url: .+/, "url: 'https://updates.alma.now/'"))] : [n, d])), /app-update\.yml in package/],
  ];
  for (const [name, mutateEntries, expectRe] of cases) {
    await withWorld({ mutateEntries }, async (w) => {
      const dir = makeFixture(w.state);
      const r = await runAccept(w.state, w.base, dir);
      assert.equal(r.status, 1, name);
      assert.match(r.stdout, expectRe, name);
    });
  }
});

// ---------------------------------------------------------------------------
// 7. dedup decision
// ---------------------------------------------------------------------------
test('dedup: latest still serving the deduped version is SKIPPED, anything else is refused', async () => {
  await withWorld({ mutateEvidence: (e) => { e.decision = 'dedup'; e.reason = 'same version already published'; } }, async (w) => {
    const dir = makeFixture(w.state);
    const r = await runAccept(w.state, w.base, dir);
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.equal(r.verdict.state, 'skipped');
    assert.match(r.summary, /Verdict: ⏭️ SKIPPED/);
  });
  await withWorld(
    {
      mutateEvidence: (e) => { e.decision = 'dedup'; e.reason = 'same version already published'; },
      mutateWorld: (w) => {
        const other = JSON.parse(JSON.stringify(w.release));
        other.tag_name = 'v0.4.3155-onebot.6';
        w.latest = other;
      },
    },
    async (w) => {
      const dir = makeFixture(w.state);
      const r = await runAccept(w.state, w.base, dir);
      assert.equal(r.status, 1);
      assert.match(r.stdout, /\[FAIL\] latest release tag is v0\.4\.3154-onebot\.6/);
    },
  );
});

// ---------------------------------------------------------------------------
// 8. workflow wiring
// ---------------------------------------------------------------------------
test('evidence: the eec688655 evidence.json shape (with slot fields) is accepted', async () => {
  await withWorld(
    { mutateEvidence: (e) => { e.slotDecision = ''; e.slotUtc = ''; e.primaryRun = ''; } },
    async (w) => {
      const dir = makeFixture(w.state);
      const r = await runAccept(w.state, w.base, dir);
      assert.equal(r.status, 0, r.stdout + r.stderr);
      assert.equal(r.verdict.state, 'success');
    },
  );
});

test('evidence: every decision value the release workflow can emit is classified', async () => {
  // published -> verify; dedup -> latest check; candidate/draft/active -> skipped.
  // (blocked is only emitted by a failed run, which is refused before evidence.)
  const cases = [
    ['published', 'stable', 'success', 0],
    ['dedup', 'stable', 'skipped', 0],
    ['candidate', 'candidate', 'skipped', 0],
    ['draft', 'draft', 'skipped', 0],
    ['active', 'stable', 'skipped', 0],
  ];
  for (const [decision, channel, state, code] of cases) {
    await withWorld({ mutateEvidence: (e) => { e.decision = decision; e.channel = channel; } }, async (w) => {
      const dir = makeFixture(w.state);
      const r = await runAccept(w.state, w.base, dir);
      assert.equal(r.status, code, `${decision}: ${r.stdout}${r.stderr}`);
      assert.equal(r.verdict.state, state, decision);
    });
  }
});

test('workflow wiring: read-only, trusted triggers only, dispatch re-check', () => {
  // triggers
  assert.match(wfText, /^\s{2}workflow_run:\s*$/m);
  assert.match(wfText, /workflows: \["OneBot fork · candidate build"\]/);
  assert.match(wfText, /types: \[completed\]/);
  assert.match(wfText, /^\s{2}workflow_dispatch:\s*$/m);
  assert.match(wfText, /runId:/);
  assert.doesNotMatch(wfText, /^\s{2}push:\s*$/m);
  assert.doesNotMatch(wfText, /^\s{2}pull_request:\s*$/m);
  // permissions: read-only
  assert.match(wfText, /permissions:\s*\n\s*contents: read\s*\n\s*actions: read/);
  assert.doesNotMatch(wfText, /contents: write/);
  assert.doesNotMatch(wfText, /actions: write/);
  // only GITHUB_TOKEN may appear as a secret
  const secrets = [...wfText.matchAll(/secrets\.([A-Za-z0-9_]+)/g)].map((m) => m[1]);
  assert.ok(secrets.length > 0, 'uses the read-only GITHUB_TOKEN for gh api');
  assert.ok(secrets.every((s) => s === 'GITHUB_TOKEN'), `unexpected secret reference: ${secrets.join(', ')}`);
  // trust boundary
  assert.match(wfText, /github\.repository == 'BAXUIE\/alma'/);
  assert.match(wfText, /github\.event_name == 'workflow_dispatch' && github\.ref == format\('refs\/heads\/\{0\}', github\.event\.repository\.default_branch\)/);
  assert.match(wfText, /github\.event\.workflow_run\.head_repository\.full_name == 'BAXUIE\/alma'/);
  assert.match(wfText, /github\.event\.workflow_run\.head_branch == github\.event\.repository\.default_branch/);
  assert.match(wfText, /github\.event\.workflow_run\.path == '\.github\/workflows\/onebot-release\.yml'/);
  // scripts come from the default branch only
  assert.match(wfText, /ref: \$\{\{ github\.event\.repository\.default_branch \}\}/);
  assert.doesNotMatch(wfText, /workflow_run\.head_sha/);
  // the self-test reads this workflow file from the sparse checkout, so the
  // checkout must cover .github (not only .github/onebot) or the run dies on ENOENT
  assert.match(wfText, /sparse-checkout: \.github\s*$/m);
  // the acceptance script and its self-test run
  assert.match(wfText, /node --test trusted\/\.github\/onebot\/release-accept\.test\.mjs/);
  assert.match(wfText, /node trusted\/\.github\/onebot\/release-accept\.mjs/);
  assert.match(wfText, /--trusted verify\/run\.json/);
  assert.match(wfText, /ALMA_UPDATE_PUBKEY: \$\{\{ vars\.ALMA_UPDATE_PUBKEY \}\}/);
  // a verdict is guaranteed even when the acceptance step crashes
  assert.match(wfText, /if: always\(\)/);
});
