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
  *"release list"*)
    if [ -f "$CASE_DIR/fail-releases" ]; then echo "gh: simulated release list failure" >&2; exit 1; fi
    cat "$CASE_DIR/releases.json" 2>/dev/null || echo "[]"
    ;;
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
  *"release view"*)
    if [ -f "$CASE_DIR/fail-release-view" ]; then echo "gh: simulated release view failure" >&2; exit 1; fi
    cat "$CASE_DIR/release-view.json" 2>/dev/null || exit 1
    ;;
  *"/compare/"*)
    cat "$CASE_DIR/compare.txt" 2>/dev/null || exit 1
    ;;
  *"contents/.github/onebot/patches?ref="*)
    ref="\${args##*ref=}"; ref="\${ref%% *}"
    cat "$CASE_DIR/in-patches-$ref.tsv" 2>/dev/null || exit 1
    ;;
  *"contents/.github/onebot/compat-anchors.json?ref="*)
    ref="\${args##*ref=}"; ref="\${ref%% *}"
    cat "$CASE_DIR/in-anchors-$ref.json" 2>/dev/null || exit 1
    ;;
  *"contents/.github/onebot/release.mjs?ref="*)
    ref="\${args##*ref=}"; ref="\${ref%% *}"
    cat "$CASE_DIR/in-releasemjs-$ref.txt" 2>/dev/null || exit 1
    ;;
  *"contents/.github/onebot/series-manifest.json?ref="*)
    ref="\${args##*ref=}"; ref="\${ref%% *}"
    cat "$CASE_DIR/in-manifest-$ref.json" 2>/dev/null || exit 1
    ;;
  *"contents/.github/workflows/onebot-release.yml?ref="*)
    ref="\${args##*ref=}"; ref="\${ref%% *}"
    cat "$CASE_DIR/in-workflow-$ref.yml" 2>/dev/null || exit 1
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

function runDedup({ event = 'schedule', runs = [], artifacts = {}, zips = {}, failRuns = false, releases = PUBLISHED, failReleases = false, releaseView = null, compareStatus = null, inputs = null, failReleaseView = false } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wf-dedup-'));
  const bin = path.join(dir, 'bin');
  fs.mkdirSync(bin);
  const gh = path.join(bin, 'gh');
  fs.writeFileSync(gh, FAKE_GH.replace(/\r\n/g, '\n'), { mode: 0o755 });
  fs.writeFileSync(path.join(dir, 'dedup.sh'), DEDUP_SCRIPT + '\n', 'utf8');
  fs.writeFileSync(path.join(dir, 'releases.json'), JSON.stringify(releases), 'utf8');
  if (failReleases) fs.writeFileSync(path.join(dir, 'fail-releases'), '1');
  if (releaseView !== null) fs.writeFileSync(path.join(dir, 'release-view.json'), JSON.stringify(releaseView), 'utf8');
  if (failReleaseView) fs.writeFileSync(path.join(dir, 'fail-release-view'), '1');
  if (compareStatus !== null) fs.writeFileSync(path.join(dir, 'compare.txt'), compareStatus + '\n', 'utf8');
  if (inputs !== null) {
    for (const [sha, spec] of Object.entries(inputs)) {
      if (spec.manifest !== undefined) fs.writeFileSync(path.join(dir, `in-manifest-${sha}.json`), spec.manifest, 'utf8');
      if (spec.anchors !== undefined) fs.writeFileSync(path.join(dir, `in-anchors-${sha}.json`), spec.anchors, 'utf8');
      if (spec.releaseMjs !== undefined) fs.writeFileSync(path.join(dir, `in-releasemjs-${sha}.txt`), spec.releaseMjs, 'utf8');
      if (spec.workflow !== undefined) fs.writeFileSync(path.join(dir, `in-workflow-${sha}.yml`), spec.workflow, 'utf8');
      if (spec.patches !== undefined) fs.writeFileSync(path.join(dir, `in-patches-${sha}.tsv`), spec.patches, 'utf8');
    }
  }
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
    UPSTREAM_TAG: 'v0.4.3124',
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
const PUBLISHED = [{ tagName: 'v0.4.3124-onebot.6', isDraft: false, isPrerelease: false }];

// Fixtures for the second dedup path: an already published release built from
// a fork commit whose build/sign inputs are byte-identical at github.sha.
const REL_SHA = 'c'.repeat(40);
// Fixed fixture manifest: the real manifest follows the upstream baseline, so
// reading it here would couple these tests to whichever version is pinned now.
const manifestText = JSON.stringify({
  schema: 'alma-onebot-series/1',
  patchVersion: '0.4.3123-onebot.6',
  patchBaseVersion: '0.4.3123',
  baseTag: 'v0.4.3123',
});
const anchorsText = fs.readFileSync(path.join(here, 'compat-anchors.json'), 'utf8');
const releaseMjsText = fs.readFileSync(path.join(here, 'release.mjs'), 'utf8');
const PATCHES_TSV = '0001-onebot.patch\taaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n';

function releaseView(overrides = {}) {
  return {
    tagName: 'v0.4.3124-onebot.6',
    isDraft: false,
    isPrerelease: false,
    targetCommitish: REL_SHA,
    body: '## OneBot fork release 0.4.3124-onebot.6\n\n' +
      `Built on official upstream \`v0.4.3124\` (\`${UPSTREAM_SHA}\`) with the pinned\n` +
      'OneBot patch series, verified tree `72040da7705d3c772fb3e0df6769d173fabdaee5`.\n',
    assets: [
      { name: 'alma-0.4.3124-onebot.6-win-x64.zip', size: 314001375 },
      { name: 'latest.yml', size: 509 },
      { name: 'SHA256SUMS.txt', size: 178 },
    ],
    ...overrides,
  };
}

function inputSet(overrides = {}) {
  return {
    manifest: manifestText,
    anchors: anchorsText,
    releaseMjs: releaseMjsText,
    workflow: wfText,
    patches: PATCHES_TSV,
    ...overrides,
  };
}

function runEquivDedup({ rel = {}, head = {}, ...rest } = {}) {
  return runDedup({
    runs: [],
    artifacts: {},
    zips: {},
    releaseView: releaseView(),
    compareStatus: 'ahead',
    inputs: { [REL_SHA]: inputSet(rel), [FORK_SHA]: inputSet(head) },
    ...rest,
  });
}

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

test('dedup: a valid candidate whose version is NOT published yet does not skip (sign + publish runs)', () => {
  const r = runDedup({ runs: [{ id: '111' }], artifacts: { 111: [ART()] }, zips: { 501: manifest(UPSTREAM_SHA) }, releases: [] });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
  assert.match(r.out.reason, /no published release/);
});

test('dedup: a draft of the same version does not count as published -> does not skip', () => {
  const r = runDedup({
    runs: [{ id: '111' }],
    artifacts: { 111: [ART()] },
    zips: { 501: manifest(UPSTREAM_SHA) },
    releases: [{ tagName: 'v0.4.3124-onebot.6', isDraft: true, isPrerelease: false }],
  });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
});

test('dedup: a published release for another upstream version does not count -> does not skip', () => {
  const r = runDedup({
    runs: [{ id: '111' }],
    artifacts: { 111: [ART()] },
    zips: { 501: manifest(UPSTREAM_SHA) },
    releases: [{ tagName: 'v0.4.3123-onebot.6', isDraft: false, isPrerelease: false }],
  });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
});

test('dedup: release list lookup error never skips (sign + publish retries) and still succeeds', () => {
  const r = runDedup({ runs: [{ id: '111' }], artifacts: { 111: [ART()] }, zips: { 501: manifest(UPSTREAM_SHA) }, failReleases: true });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
  assert.match(r.stdout, /could not list releases/);
});

// ---------------------------------------------------------------------------
// Dedup, second path: input-equivalent published release (docs / schedule-time
// only commits must not rebuild; anything else still rebuilds).
// ---------------------------------------------------------------------------
test('dedup: input-equivalent published release skips a schedule run after a schedule-time-only commit', () => {
  const wfBefore = wfText.replace("'17 22 * * *'", "'0 22 * * *'");
  assert.notEqual(wfBefore, wfText, 'fixture must change a cron line');
  const r = runEquivDedup({ rel: { workflow: wfBefore } });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'true');
  assert.equal(r.out.prior_run, 'v0.4.3124-onebot.6');
  assert.match(r.out.reason, /input-equivalent published release v0\.4\.3124-onebot\.6/);
});

test('dedup: identical build/sign inputs at both commits skip without a prior candidate artifact', () => {
  const r = runEquivDedup();
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'true');
});

test('dedup: a change inside a build/sign job is NOT input-equivalent -> rebuilds', () => {
  const wfChanged = wfText.replace('run: pnpm build:web', 'run: pnpm build:web --changed');
  assert.notEqual(wfChanged, wfText, 'fixture must change the build job');
  const r = runEquivDedup({ head: { workflow: wfChanged } });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
  assert.match(r.out.reason, /build\/sign inputs differ/);
});

test('dedup: a changed patch series is NOT input-equivalent -> rebuilds', () => {
  const r = runEquivDedup({ head: { patches: PATCHES_TSV + '0002-other.patch\tbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n' } });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
  assert.match(r.out.reason, /build\/sign inputs differ/);
});

test('dedup: a changed release.mjs or compat anchors is NOT input-equivalent -> rebuilds', () => {
  for (const head of [{ releaseMjs: releaseMjsText + '\n// changed\n' }, { anchors: anchorsText + ' ' }]) {
    const r = runEquivDedup({ head });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.out.skip, 'false');
  }
});

test('dedup: release body naming another upstream sha does not skip', () => {
  const r = runEquivDedup({ releaseView: releaseView({ body: `Built on official upstream \`v0.4.3124\` (\`${OTHER_SHA}\`)` }) });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
});

test('dedup: a draft or prerelease of the expected tag does not skip', () => {
  for (const patch of [{ isDraft: true }, { isPrerelease: true }]) {
    const r = runEquivDedup({ releaseView: releaseView(patch) });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.out.skip, 'false');
  }
});

test('dedup: a manifest with another patch suffix expects another tag -> does not skip', () => {
  const m = JSON.parse(manifestText);
  m.patchVersion = m.patchBaseVersion + '-onebot.7';
  const text = JSON.stringify(m);
  const r = runEquivDedup({ rel: { manifest: text }, head: { manifest: text } });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
});

test('dedup: a release missing its assets does not skip', () => {
  const r = runEquivDedup({ releaseView: releaseView({ assets: [{ name: 'latest.yml', size: 509 }] }) });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
});

test('dedup: a release commit that is not an ancestor of github.sha does not skip', () => {
  const r = runEquivDedup({ compareStatus: 'diverged' });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
});

test('dedup: missing input evidence falls back to the old behaviour (rebuilds)', () => {
  for (const head of [{ manifest: undefined }, { releaseMjs: undefined }]) {
    const r = runEquivDedup({ head });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.out.skip, 'false');
  }
});

test('dedup: release view lookup failure falls back to rebuild and still succeeds', () => {
  const r = runEquivDedup({ failReleaseView: true });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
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
  // Only the two clean release jobs hold contents: write; the signing key is
  // referenced by the sign job's sign step alone.
  const writeJobs = [...wfText.matchAll(/^\s+contents:\s*write\s*$/gm)].length;
  assert.equal(writeJobs, 2);
  assert.match(jobBlock('release-draft'), /contents:\s*write/);
  assert.match(jobBlock('release-stable'), /contents:\s*write/);
  assert.equal([...wfText.matchAll(/secrets\.ALMA_UPDATE_SIGNING_KEY/g)].length, 1);
  assert.match(jobBlock('sign'), /secrets\.ALMA_UPDATE_SIGNING_KEY/);
});

test('wiring: verify is skipped only by dedup skip and still needs preflight+upstream', () => {
  const verify = jobBlock('verify');
  assert.match(verify, /needs: \[preflight, upstream, dedup\]/);
  assert.match(verify, /if: needs\.dedup\.outputs\.skip != 'true'/);
  assert.match(verify, /go test \.\/internal\/onebot\/ -count=1 -v/);
  assert.match(verify, /TestWebGuardCases/);
  assert.match(verify, /TestPrivateRoundTrip/);
});

test('wiring: schedule keeps both Beijing-time crons (off the hour) and no push/pull_request trigger', () => {
  assert.match(wfText, /- cron: '17 22 \* \* \*'/);
  assert.match(wfText, /- cron: '17 10 \* \* \*'/);
  // The preflight guard must accept exactly the same crons the workflow declares.
  assert.match(wfText, /'17 22 \* \* \*'\|'17 10 \* \* \*'\) ;;/);
  const onBlock = wfText.match(/^on:\n([\s\S]*?)^permissions:/m);
  assert.ok(onBlock);
  assert.doesNotMatch(onBlock[1], /^\s+push:/m);
  assert.doesNotMatch(onBlock[1], /^\s+pull_request:/m);
  assert.match(onBlock[1], /^\s+schedule:/m);
  assert.match(onBlock[1], /^\s+workflow_dispatch:/m);
});

test('wiring: sign runs only from the trusted repo default branch for schedule / manual stable / manual draft', () => {
  const sign = jobBlock('sign');
  assert.match(sign, /environment: onebot-release-signing/);
  assert.match(sign, /github\.repository == 'BAXUIE\/alma'/);
  assert.match(sign, /github\.ref == format\('refs\/heads\/\{0\}', github\.event\.repository\.default_branch\)/);
  assert.match(sign, /github\.event_name == 'schedule'/);
  assert.match(sign, /needs\.preflight\.outputs\.release_channel == 'stable'/);
  assert.match(sign, /needs\.preflight\.outputs\.release_channel == 'draft'/);
  assert.match(sign, /needs: \[preflight, upstream, verify, build\]/);
  // exactly one job is bound to the signing environment
  assert.equal([...wfText.matchAll(/^\s+environment: onebot-release-signing\s*$/gm)].length, 1);
});

test('wiring: every needs.<job> reference is a declared dependency of that job', () => {
  const jobs = ['preflight', 'upstream', 'dedup', 'verify', 'build', 'sign', 'release-draft', 'release-stable', 'summary'];
  for (const j of jobs) {
    const blk = jobBlock(j);
    const mArr = blk.match(/^\s+needs: \[([^\]]*)\]/m);
    const mOne = blk.match(/^\s+needs: ([a-z][a-z-]*)\s*$/m);
    const declared = mArr ? mArr[1].split(',').map((s) => s.trim()) : mOne ? [mOne[1]] : [];
    const refs = new Set([...blk.matchAll(/needs\.([a-z][a-z-]*)\./g)].map((x) => x[1]));
    for (const r of refs) {
      assert.ok(declared.includes(r), `${j}: references needs.${r} but needs: [${declared.join(', ')}] does not declare it`);
    }
  }
});

test('wiring: draft stays manual-draft-only; stable publish is its own clean job (no signing env, no upstream tree)', () => {
  const draft = jobBlock('release-draft');
  assert.match(draft, /if: github\.event_name == 'workflow_dispatch' && needs\.preflight\.outputs\.release_channel == 'draft' && needs\.sign\.outputs\.signed == 'true'/);
  const stable = jobBlock('release-stable');
  assert.match(stable, /needs: \[preflight, upstream, verify, build, sign\]/);
  assert.match(stable, /needs\.preflight\.outputs\.release_channel == 'stable' && needs\.sign\.outputs\.signed == 'true'/);
  assert.doesNotMatch(stable, /\n\s+environment:/);
  assert.match(stable, /verify-feed/);
  assert.match(stable, /verify-stable/);
  assert.match(stable, /--latest/);
  assert.match(stable, /--draft=false --latest/);
  for (const j of ['sign', 'release-draft', 'release-stable']) {
    const blk = jobBlock(j);
    assert.match(blk, /sparse-checkout: \.github\/onebot/, `${j}: trusted sparse checkout`);
    assert.doesNotMatch(blk, /onebot-tree/, `${j}: must not touch the built tree`);
  }
});

test('wiring: schedule resolves to the stable channel; dispatch offers candidate, draft and stable', () => {
  assert.match(wfText, /UPSTREAM_REF="latest"\n\s+RELEASE_CHANNEL="stable"/);
  const onBlock = wfText.match(/^on:\n([\s\S]*?)^permissions:/m)[1];
  for (const opt of ['- candidate', '- draft', '- stable']) assert.ok(onBlock.includes(opt), `releaseChannel option ${opt}`);
});

test('wiring: summary needs dedup and reports the dedup skip verdict', () => {
  const summary = jobBlock('summary');
  assert.match(summary, /needs: \[preflight, upstream, dedup, verify, build, sign, release-draft, release-stable\]/);
  assert.match(summary, /DEDUP_SKIP: \$\{\{ needs\.dedup\.outputs\.skip \}\}/);
  assert.match(summary, /RESULT_STABLE: \$\{\{ needs\.release-stable\.result \}\}/);
  assert.match(summary, /SKIPPED by dedup/);
});

test('wiring: summary treats a dedup skip as expected, not blocked', () => {
  const summary = jobBlock('summary');
  assert.ok(summary.includes('dedup skipped verify/build/sign/release'), 'dedup skip must not be reported as blocked');
  assert.ok(summary.includes('prior run / release:'));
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

// ---------------------------------------------------------------------------
// verify-stable: anti-rollback + same-version gate run right before the stable
// publish job attaches the signed assets as the latest Release.
// ---------------------------------------------------------------------------
const releaseMjs = path.join(here, 'release.mjs');

function runReleaseMjs(args) {
  const p = spawnSync(process.execPath, [releaseMjs, ...args], { encoding: 'utf8', timeout: 60000 });
  return { status: p.status, stdout: p.stdout || '', stderr: p.stderr || '' };
}

function runVerifyStable(releases, { version = '0.4.3124-onebot.6', tag = 'v0.4.3124-onebot.6' } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wf-stable-'));
  const file = path.join(dir, 'releases.json');
  fs.writeFileSync(file, JSON.stringify(releases), 'utf8');
  const out = path.join(dir, 'out.txt');
  const r = runReleaseMjs(['verify-stable', '--releases', file, '--version', version, '--tag', tag, '--github-output', out]);
  const outText = fs.existsSync(out) ? fs.readFileSync(out, 'utf8') : '';
  fs.rmSync(dir, { recursive: true, force: true });
  const kv = {};
  for (const line of outText.split(/\r?\n/)) {
    const i = line.indexOf('=');
    if (i > 0) kv[line.slice(0, i)] = line.slice(i + 1);
  }
  return { ...r, out: kv };
}

test('verify-stable: nothing published yet -> may publish', () => {
  const r = runVerifyStable([]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.already_published, 'false');
});

test('verify-stable: older published versions do not block a newer one', () => {
  const r = runVerifyStable([
    { tagName: 'v0.4.3123-onebot.6', isDraft: false },
    { tagName: '0.4.3122-onebot.6-on-v0.4.3122', isDraft: false },
  ]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.already_published, 'false');
  assert.equal(r.out.latest_published_version, '0.4.3123-onebot.6');
});

test('verify-stable: the same version already published -> already_published=true (no duplicate)', () => {
  const r = runVerifyStable([{ tagName: 'v0.4.3124-onebot.6', isDraft: false }]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.already_published, 'true');
});

test('verify-stable: legacy -on-v<tag> spelling of the same version counts as published', () => {
  const r = runVerifyStable([{ tagName: '0.4.3124-onebot.6-on-v0.4.3124', isDraft: false }]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.already_published, 'true');
});

test('verify-stable: a draft of the same version is not published and does not count', () => {
  const r = runVerifyStable([{ tagName: 'v0.4.3124-onebot.6', isDraft: true }]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.already_published, 'false');
});

test('verify-stable: a newer published version blocks an older one (anti-rollback)', () => {
  const r = runVerifyStable([{ tagName: 'v0.5.0-onebot.6', isDraft: false }]);
  assert.notEqual(r.status, 0);
  assert.match(r.stderr + r.stdout, /anti-rollback/);
});

test('verify-stable: a higher -onebot.N of the same base blocks a lower one (anti-rollback)', () => {
  const r = runVerifyStable([{ tagName: 'v0.4.3124-onebot.7', isDraft: false }]);
  assert.notEqual(r.status, 0);
  assert.match(r.stderr + r.stdout, /anti-rollback/);
});

test('verify-stable: a version that is not X.Y.Z-onebot.N is refused', () => {
  const r = runVerifyStable([], { version: '0.4.3124', tag: 'v0.4.3124' });
  assert.notEqual(r.status, 0);
});

test('refuse-published: a published stable release blocks the same version under another tag spelling', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wf-refuse-'));
  const file = path.join(dir, 'releases.json');
  fs.writeFileSync(file, JSON.stringify([{ tagName: 'v0.4.3124-onebot.6', isDraft: false }]), 'utf8');
  const r = runReleaseMjs(['refuse-published', '--releases', file, '--tag', '0.4.3124-onebot.6', '--version', '0.4.3124-onebot.6']);
  fs.rmSync(dir, { recursive: true, force: true });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr + r.stdout, /already PUBLISHED/);
});

test('refuse-published: a draft of the same version is only refreshed, not refused', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wf-refuse-'));
  const file = path.join(dir, 'releases.json');
  fs.writeFileSync(file, JSON.stringify([{ tagName: 'v0.4.3124-onebot.6', isDraft: true }]), 'utf8');
  const r = runReleaseMjs(['refuse-published', '--releases', file, '--tag', 'v0.4.3124-onebot.6', '--version', '0.4.3124-onebot.6']);
  fs.rmSync(dir, { recursive: true, force: true });
  assert.equal(r.status, 0, r.stderr);
});
