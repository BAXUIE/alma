#!/usr/bin/env node
// Dedicated tests for the scheduled-dedup step and the workflow wiring in
// .github/workflows/onebot-release.yml.
//
// No external dependencies: node:test + node:assert + bash + python3 (the same
// tools the dedup step itself uses). Run with:
//
//   node --test .github/onebot/workflow-dedup.test.mjs
//
// The dedup step's bash script is extracted from the workflow YAML by
// indentation and executed against a fake `gh` in a temp dir, so every branch
// below exercises the real script that CI runs.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..', '..');
const wfPath = path.join(repoRoot, '.github', 'workflows', 'onebot-release.yml');
const wfText = fs.readFileSync(wfPath, 'utf8');

const REPO = 'BAXUIE/alma';
const FORK_SHA = 'f'.repeat(40);
const UPSTREAM_SHA = 'a'.repeat(40);
const OTHER_SHA = 'b'.repeat(40);
const THIS_RUN = '9001';

function bashExe() {
  if (process.platform !== 'win32') return 'bash';
  const candidates = [
    process.env.ALMA_TEST_BASH,
    'C:/Program Files/Git/bin/bash.exe',
    'C:/Program Files/Git/usr/bin/bash.exe',
  ].filter(Boolean);
  for (const c of candidates) if (fs.existsSync(c)) return c;
  throw new Error('Git Bash not found (set ALMA_TEST_BASH)');
}

function pythonExe() {
  return process.env.ALMA_TEST_PYTHON || (process.platform === 'win32' ? 'python' : 'python3');
}

// Pull the `run: |` block of the step whose name contains `needle`.
function extractStepRun(needle) {
  const lines = wfText.split(/\r?\n/);
  const start = lines.findIndex((l) => l.includes(needle));
  assert.ok(start >= 0, `step not found: ${needle}`);
  let i = start;
  while (i < lines.length && !/^\s*run: \|\s*$/.test(lines[i])) i += 1;
  assert.ok(i < lines.length, `run: | not found after: ${needle}`);
  const runIndent = lines[i].match(/^(\s*)/)[1].length;
  const body = [];
  for (i += 1; i < lines.length; i += 1) {
    const l = lines[i];
    if (l.trim() === '') {
      body.push('');
      continue;
    }
    if (l.match(/^(\s*)/)[1].length <= runIndent) break;
    body.push(l);
  }
  const nonEmpty = body.filter((l) => l.trim() !== '');
  const base = Math.min(...nonEmpty.map((l) => l.match(/^(\s*)/)[1].length));
  return body.map((l) => l.slice(base)).join('\n');
}

const DEDUP_SCRIPT = extractStepRun('Look for a reusable candidate');

const FAKE_GH = `#!/usr/bin/env bash
echo "$*" >> "$CASE_DIR/calls.log"
args="$*"
case "$args" in
  *"/actions/workflows/"*"/runs?"*)
    if [ -f "$CASE_DIR/fail-runs" ]; then echo "gh: simulated API failure" >&2; exit 1; fi
    cat "$CASE_DIR/runs.tsv" 2>/dev/null
    ;;
  *"/actions/runs/"*"/artifacts?"*)
    run="\${args#*actions/runs/}"; run="\${run%%/*}"
    cat "$CASE_DIR/arts-$run.tsv" 2>/dev/null
    ;;
  *"/actions/artifacts/"*"/zip"*)
    art="\${args#*actions/artifacts/}"; art="\${art%%/*}"
    cat "$CASE_DIR/art-$art.zip" 2>/dev/null
    ;;
  *)
    echo "unexpected gh call: $args" >&2
    exit 2
    ;;
esac
`;

function manifest(upstreamSha, extra = {}) {
  return JSON.stringify({
    schema: 'alma-onebot-candidate/1',
    version: '0.4.3123-onebot.6',
    upstream: { tag: 'v0.4.3123', commit: upstreamSha },
    ...extra,
  });
}

function makeZip(dir, name, manifestText) {
  const zipPath = path.join(dir, name);
  if (manifestText === null) {
    // A zip without BUILD-MANIFEST.json at all.
    const py = spawnSync(pythonExe(), ['-c',
      'import sys, zipfile\nz = zipfile.ZipFile(sys.argv[1], "w")\nz.writestr("other.txt", "x")\nz.close()\n', zipPath],
      { encoding: 'utf8' });
    assert.equal(py.status, 0, py.stderr);
    return zipPath;
  }
  const mf = path.join(dir, name + '.json');
  fs.writeFileSync(mf, manifestText, 'utf8');
  const py = spawnSync(pythonExe(), ['-c',
    'import sys, zipfile\nz = zipfile.ZipFile(sys.argv[1], "w")\nz.write(sys.argv[2], "BUILD-MANIFEST.json")\nz.close()\n',
    zipPath, mf], { encoding: 'utf8' });
  assert.equal(py.status, 0, py.stderr);
  return zipPath;
}

function futureIso(days = 7) {
  return new Date(Date.now() + days * 86400 * 1000).toISOString().replace(/\.\d+Z$/, 'Z');
}
function pastIso(days = 1) {
  return new Date(Date.now() - days * 86400 * 1000).toISOString().replace(/\.\d+Z$/, 'Z');
}

function runDedup({ event = 'schedule', runs = [], artifacts = {}, zips = {}, failRuns = false } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wf-dedup-'));
  const bin = path.join(dir, 'bin');
  fs.mkdirSync(bin);
  const gh = path.join(bin, 'gh');
  fs.writeFileSync(gh, FAKE_GH.replace(/\r\n/g, '\n'), { mode: 0o755 });
  fs.writeFileSync(path.join(dir, 'dedup.sh'), DEDUP_SCRIPT + '\n', 'utf8');
  fs.writeFileSync(path.join(dir, 'runs.tsv'),
    runs.map((r) => [r.id, r.head_sha ?? FORK_SHA, r.conclusion ?? 'success'].join('\t')).join('\n') + (runs.length ? '\n' : ''));
  for (const [runId, arts] of Object.entries(artifacts)) {
    fs.writeFileSync(path.join(dir, `arts-${runId}.tsv`),
      arts.map((a) => [a.id, a.name, String(a.expired ?? false), a.expires_at ?? futureIso()].join('\t')).join('\n') + '\n');
  }
  for (const [artId, spec] of Object.entries(zips)) {
    makeZip(dir, `art-${artId}.zip`, spec === null ? null : (typeof spec === 'string' ? spec : manifest(UPSTREAM_SHA)));
  }
  if (failRuns) fs.writeFileSync(path.join(dir, 'fail-runs'), '1');
  const wrapper = [
    '#!/usr/bin/env bash',
    'export PATH="$PWD/bin:$PATH"',
    'export GITHUB_OUTPUT="$PWD/out.txt"',
    'bash ./dedup.sh',
    '',
  ].join('\n');
  fs.writeFileSync(path.join(dir, 'case.sh'), wrapper, 'utf8');
  const env = {
    ...process.env,
    CASE_DIR: dir.replace(/\\/g, '/'),
    EVENT_NAME: event,
    THIS_REPO: REPO,
    THIS_RUN_ID: THIS_RUN,
    FORK_SHA,
    UPSTREAM_SHA,
    WORKFLOW_FILE: 'onebot-release.yml',
  };
  const p = spawnSync(bashExe(), ['case.sh'], { cwd: dir, env, encoding: 'utf8', timeout: 60000 });
  const outText = fs.existsSync(path.join(dir, 'out.txt')) ? fs.readFileSync(path.join(dir, 'out.txt'), 'utf8') : '';
  const out = {};
  for (const line of outText.split(/\r?\n/)) {
    const i = line.indexOf('=');
    if (i > 0) out[line.slice(0, i)] = line.slice(i + 1);
  }
  const calls = fs.existsSync(path.join(dir, 'calls.log')) ? fs.readFileSync(path.join(dir, 'calls.log'), 'utf8') : '';
  fs.rmSync(dir, { recursive: true, force: true });
  return { status: p.status, stdout: p.stdout || '', stderr: p.stderr || '', out, calls };
}

const ART = (id = '501', extra = {}) => ({ id: String(id), name: 'onebot-candidate-0.4.3123-onebot.6-on-v0.4.3123', expired: false, ...extra });

test('dedup: manual run is never deduplicated and never calls the API', () => {
  const r = runDedup({ event: 'workflow_dispatch', runs: [{ id: '111' }], artifacts: { 111: [ART()] }, zips: { 501: manifest(UPSTREAM_SHA) } });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
  assert.match(r.out.reason, /manual/);
  assert.equal(r.calls, '');
});

test('dedup: schedule skips when a successful run at the same fork+upstream sha has an unexpired candidate', () => {
  const r = runDedup({ runs: [{ id: '111' }], artifacts: { 111: [ART()] }, zips: { 501: manifest(UPSTREAM_SHA) } });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'true');
  assert.equal(r.out.prior_run, '111');
  assert.match(r.out.reason, /existing successful, unexpired candidate/);
  assert.match(r.calls, new RegExp(`actions/workflows/onebot-release.yml/runs\\?head_sha=${FORK_SHA}&status=success`));
});

test('dedup: schedule rebuilds when there is no successful run', () => {
  const r = runDedup({ runs: [], artifacts: {}, zips: {} });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
});

test('dedup: a run with conclusion != success does not count (failed run retries)', () => {
  const r = runDedup({ runs: [{ id: '111', conclusion: 'failure' }], artifacts: { 111: [ART()] }, zips: { 501: manifest(UPSTREAM_SHA) } });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
});

test('dedup: expired artifact (expired=true) is ignored and the run retries', () => {
  const r = runDedup({ runs: [{ id: '111' }], artifacts: { 111: [ART('501', { expired: true })] }, zips: { 501: manifest(UPSTREAM_SHA) } });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
});

test('dedup: artifact whose expires_at is in the past is ignored (expired=false but stale)', () => {
  const r = runDedup({ runs: [{ id: '111' }], artifacts: { 111: [ART('501', { expires_at: pastIso() })] }, zips: { 501: manifest(UPSTREAM_SHA) } });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
});

test('dedup: a candidate built on a different upstream sha does not count', () => {
  const r = runDedup({ runs: [{ id: '111' }], artifacts: { 111: [ART()] }, zips: { 501: manifest(OTHER_SHA) } });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
});

test('dedup: a prior run at a different fork sha does not count', () => {
  const r = runDedup({ runs: [{ id: '111', head_sha: OTHER_SHA }], artifacts: { 111: [ART()] }, zips: { 501: manifest(UPSTREAM_SHA) } });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
});

test('dedup: the current run id is never treated as a prior candidate', () => {
  const r = runDedup({ runs: [{ id: THIS_RUN }], artifacts: { [THIS_RUN]: [ART()] }, zips: { 501: manifest(UPSTREAM_SHA) } });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
});

test('dedup: only onebot-candidate-* artifacts count (unsigned assets are ignored)', () => {
  const r = runDedup({
    runs: [{ id: '111' }],
    artifacts: { 111: [ART('777', { name: 'onebot-assets-unsigned-0.4.3123-onebot.6' })] },
    zips: { 777: manifest(UPSTREAM_SHA) },
  });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
});

test('dedup: a candidate zip without BUILD-MANIFEST.json does not count', () => {
  const r = runDedup({ runs: [{ id: '111' }], artifacts: { 111: [ART()] }, zips: { 501: null } });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
});

test('dedup: a manifest of another schema does not count', () => {
  const r = runDedup({
    runs: [{ id: '111' }],
    artifacts: { 111: [ART()] },
    zips: { 501: JSON.stringify({ schema: 'other/1', upstream: { commit: UPSTREAM_SHA } }) },
  });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
});

test('dedup: lookup error never skips (build retries) and still succeeds', () => {
  const r = runDedup({ runs: [{ id: '111' }], artifacts: { 111: [ART()] }, zips: { 501: manifest(UPSTREAM_SHA) }, failRuns: true });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
  assert.match(r.stdout, /could not list workflow runs; rebuilding instead of skipping/);
});

test('dedup: newest run mismatched, older run matching -> skips on the older run', () => {
  const r = runDedup({
    runs: [{ id: '222' }, { id: '111' }],
    artifacts: { 222: [ART('601')], 111: [ART('501')] },
    zips: { 601: manifest(OTHER_SHA), 501: manifest(UPSTREAM_SHA) },
  });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'true');
  assert.equal(r.out.prior_run, '111');
});

test('dedup: expired candidate on newest run, valid on older run -> skips on the older run', () => {
  const r = runDedup({
    runs: [{ id: '222' }, { id: '111' }],
    artifacts: { 222: [ART('601', { expired: true })], 111: [ART('501')] },
    zips: { 601: manifest(UPSTREAM_SHA), 501: manifest(UPSTREAM_SHA) },
  });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'true');
  assert.equal(r.out.prior_run, '111');
});

// ---------------------------------------------------------------------------
// Workflow wiring: no write permission added, dedup only gates verify, signing
// approval and the existing gates stay in place.
// ---------------------------------------------------------------------------
function jobBlock(name) {
  const lines = wfText.split(/\r?\n/);
  const start = lines.findIndex((l) => l === `  ${name}:`);
  assert.ok(start >= 0, `job block not found: ${name}`);
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i += 1) {
    if (/^  [a-z][a-z-]*:\s*$/.test(lines[i])) {
      end = i;
      break;
    }
  }
  return lines.slice(start, end).join('\n');
}

test('wiring: top-level permissions stay read-only; dedup job adds only actions: read', () => {
  const top = wfText.match(/^permissions:\n((?:  .*\n)+)/m);
  assert.ok(top, 'top-level permissions not found');
  assert.match(top[1], /contents: read/);
  assert.doesNotMatch(top[1], /write/);
  const dedup = jobBlock('dedup');
  assert.match(dedup, /actions: read/);
  assert.match(dedup, /contents: read/);
  assert.doesNotMatch(dedup, /:\s*write/);
  // release-draft stays the only job with contents: write (manual draft only).
  const writeJobs = [...wfText.matchAll(/^\s+contents:\s*write\s*$/gm)].length;
  assert.equal(writeJobs, 1);
  assert.match(jobBlock('release-draft'), /contents:\s*write/);
});

test('wiring: verify is skipped only by dedup skip and still needs preflight+upstream', () => {
  const verify = jobBlock('verify');
  assert.match(verify, /needs: \[preflight, upstream, dedup\]/);
  assert.match(verify, /if: needs\.dedup\.outputs\.skip != 'true'/);
  assert.match(verify, /go test \.\/internal\/onebot\/ -count=1 -v/);
  assert.match(verify, /TestWebGuardCases/);
  assert.match(verify, /TestPrivateRoundTrip/);
});

test('wiring: schedule keeps both Beijing-time crons and no push/pull_request trigger', () => {
  assert.match(wfText, /- cron: '0 22 \* \* \*'/);
  assert.match(wfText, /- cron: '0 10 \* \* \*'/);
  const onBlock = wfText.match(/^on:\n([\s\S]*?)^permissions:/m);
  assert.ok(onBlock);
  assert.doesNotMatch(onBlock[1], /^\s+push:/m);
  assert.doesNotMatch(onBlock[1], /^\s+pull_request:/m);
  assert.match(onBlock[1], /^\s+schedule:/m);
  assert.match(onBlock[1], /^\s+workflow_dispatch:/m);
});

test('wiring: signing approval and manual-draft-only release boundary are preserved', () => {
  const sign = jobBlock('sign');
  assert.match(sign, /environment: onebot-release-signing/);
  assert.match(sign, /if: github\.event_name == 'workflow_dispatch' && needs\.preflight\.outputs\.release_channel == 'draft'/);
  const draft = jobBlock('release-draft');
  assert.match(draft, /if: github\.event_name == 'workflow_dispatch' && needs\.preflight\.outputs\.release_channel == 'draft' && needs\.sign\.outputs\.signed == 'true'/);
});

test('wiring: summary needs dedup and reports the dedup skip verdict', () => {
  const summary = jobBlock('summary');
  assert.match(summary, /needs: \[preflight, upstream, dedup, verify, build, sign, release-draft\]/);
  assert.match(summary, /DEDUP_SKIP: \$\{\{ needs\.dedup\.outputs\.skip \}\}/);
  assert.match(summary, /SKIPPED by dedup/);
});

test('wiring: verify runs the dedicated self-test before the patch checks', () => {
  const verify = jobBlock('verify');
  assert.match(verify, /node --test \.github\/onebot\/workflow-dedup\.test\.mjs/);
  assert.ok(verify.indexOf('workflow-dedup.test.mjs') < verify.indexOf('verify-series'), 'self-test must run before verify-series');
});

test('wiring: verify and build fetch the pinned manifest baseline tag before verify-series', () => {
  for (const job of ['verify', 'build']) {
    const block = jobBlock(job);
    const fetchIdx = block.indexOf('Ensure the pinned upstream baseline tag is present');
    const seriesIdx = block.indexOf('release.mjs verify-series');
    assert.ok(fetchIdx >= 0, `${job}: baseline fetch step missing`);
    assert.ok(seriesIdx > fetchIdx, `${job}: baseline fetch must run before verify-series`);
    assert.match(block, /git fetch --no-tags "\$UPSTREAM_URL" "refs\/tags\/\$\{base_tag\}:refs\/tags\/\$\{base_tag\}"/);
    assert.match(block, /\[ "\$got" = "\$base_commit" \]/);
    assert.match(block, /series-manifest\.json'\)\.baseTag/);
    assert.match(block, /series-manifest\.json'\)\.baseCommit/);
  }
});
