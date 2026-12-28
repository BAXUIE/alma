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
import crypto from 'node:crypto';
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
  *"repos/BAXUIE/alma/releases/tags/"*)
    tag="\${args##*/releases/tags/}"; tag="\${tag%% *}"
    if [ -f "$CASE_DIR/fail-reltag" ]; then echo "gh: simulated release tag failure" >&2; exit 1; fi
    cat "$CASE_DIR/reltags-$tag.json" 2>/dev/null || exit 1
    ;;
  *"repos/BAXUIE/alma/releases/latest"*)
    if [ -f "$CASE_DIR/fail-rel-latest" ]; then echo "gh: simulated latest release failure" >&2; exit 1; fi
    cat "$CASE_DIR/rel-latest.json" 2>/dev/null || exit 1
    ;;
  *"contents/.github/onebot/rollback-denylist.json?ref="*)
    cat "$CASE_DIR/rollback-denylist.json" 2>/dev/null || exit 1
    ;;
  *"repos/BAXUIE/alma/git/ref/heads/"*)
    cat "$CASE_DIR/refhead.txt" 2>/dev/null || exit 1
    ;;
  *"/actions/jobs/"*"/logs"*)
    jid="\${args#*actions/jobs/}"; jid="\${jid%%/*}"
    if [ -f "$CASE_DIR/fail-joblogs" ]; then echo "gh: simulated job log 403" >&2; exit 1; fi
    [ -f "$CASE_DIR/joblog-$jid.txt" ] || exit 1
    cat "$CASE_DIR/joblog-$jid.txt"
    ;;
  *"/actions/runs/"*"/jobs?"*)
    run="\${args#*actions/runs/}"; run="\${run%%/*}"
    cat "$CASE_DIR/jobs-$run.json" 2>/dev/null || exit 1
    ;;
  *"contents/.github/onebot/desktop-acceptance/overlay/desktop-native/internal/app?ref="*)
    ref="\${args##*ref=}"; ref="\${ref%% *}"
    cat "$CASE_DIR/in-gate-app-$ref.tsv" 2>/dev/null || exit 1
    ;;
  *"contents/.github/onebot/desktop-acceptance/overlay/desktop-native/internal/nupdate?ref="*)
    ref="\${args##*ref=}"; ref="\${ref%% *}"
    cat "$CASE_DIR/in-gate-nup-$ref.tsv" 2>/dev/null || exit 1
    ;;
  *"contents/.github/onebot/desktop-acceptance?ref="*)
    ref="\${args##*ref=}"; ref="\${ref%% *}"
    cat "$CASE_DIR/in-gate-top-$ref.tsv" 2>/dev/null || exit 1
    ;;
  *"release list"*)
    if [ -f "$CASE_DIR/fail-releases" ]; then echo "gh: simulated release list failure" >&2; exit 1; fi
    cat "$CASE_DIR/releases.json" 2>/dev/null || echo "[]"
    ;;
  *"repos/BAXUIE/alma/releases?"*)
    if [ -f "$CASE_DIR/fail-releases" ]; then echo "gh: simulated release list failure" >&2; exit 1; fi
    cat "$CASE_DIR/releases.json" 2>/dev/null || echo "[]"
    ;;
  *"/actions/workflows/"*"/runs?"*)
    case "$args" in
      *"created="*)
        if [ -f "$CASE_DIR/fail-slot" ]; then echo "gh: simulated slot lookup failure" >&2; exit 1; fi
        cat "$CASE_DIR/slot-runs.tsv" 2>/dev/null
        ;;
      *)
        if [ -f "$CASE_DIR/fail-runs" ]; then echo "gh: simulated API failure" >&2; exit 1; fi
        cat "$CASE_DIR/runs.tsv" 2>/dev/null
        ;;
    esac
    ;;
  *"/actions/runs/"*"/artifacts?"*)
    run="\${args#*actions/runs/}"; run="\${run%%/*}"
    cat "$CASE_DIR/arts-$run.tsv" 2>/dev/null
    ;;
  *"/actions/artifacts/"*"/zip"*)
    art="\${args#*actions/artifacts/}"; art="\${art%%/*}"
    cat "$CASE_DIR/art-$art.zip" 2>/dev/null
    ;;
  *"/actions/artifacts?"*)
    if [ -f "$CASE_DIR/fail-artifacts" ]; then echo "gh: simulated artifacts list 403" >&2; exit 1; fi
    cat "$CASE_DIR/artifacts.json" 2>/dev/null || exit 1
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
  *"repos/BAXUIE/alma/actions/runs/"*)
    rest="\${args##*/actions/runs/}"
    case "$rest" in
      */*) echo "unexpected gh call: $args" >&2; exit 2 ;;
    esac
    cat "$CASE_DIR/run-$rest.json" 2>/dev/null || exit 1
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
      { encoding: 'utf8', windowsHide: true });
    assert.equal(py.status, 0, py.stderr);
    return zipPath;
  }
  const mf = path.join(dir, name + '.json');
  fs.writeFileSync(mf, manifestText, 'utf8');
  const py = spawnSync(pythonExe(), ['-c',
    'import sys, zipfile\nz = zipfile.ZipFile(sys.argv[1], "w")\nz.write(sys.argv[2], "BUILD-MANIFEST.json")\nz.close()\n',
    zipPath, mf], { encoding: 'utf8', windowsHide: true });
  assert.equal(py.status, 0, py.stderr);
  return zipPath;
}

function makeEvidenceZip(dir, name, evidenceText) {
  const zipPath = path.join(dir, name);
  const evPath = path.join(dir, `${name}.evidence.json`);
  fs.writeFileSync(evPath, evidenceText, 'utf8');
  const py = spawnSync(pythonExe(), ['-c',
    'import sys, zipfile\nz = zipfile.ZipFile(sys.argv[1], "w")\nz.write(sys.argv[2], "evidence.json")\nz.close()\n',
    zipPath, evPath], { encoding: 'utf8', windowsHide: true });
  assert.equal(py.status, 0, py.stderr);
  fs.rmSync(evPath, { force: true });
  return zipPath;
}

function futureIso(days = 7) {
  return new Date(Date.now() + days * 86400 * 1000).toISOString().replace(/\.\d+Z$/, 'Z');
}
function pastIso(days = 1) {
  return new Date(Date.now() - days * 86400 * 1000).toISOString().replace(/\.\d+Z$/, 'Z');
}
function isoAt(now) {
  return now || futureIso(1);
}
function slotEvidence(stdout) {
  const line = stdout.split(/\r?\n/).find((l) => l.startsWith('ONEBOT_SLOT_EVIDENCE '));
  assert.ok(line, 'slot evidence line missing from dedup stdout');
  return JSON.parse(line.slice('ONEBOT_SLOT_EVIDENCE '.length));
}

const FAKE_CURL = `#!/usr/bin/env bash
echo "curl $*" >> "$CASE_DIR/curl.log"
out=""
url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    --max-time) shift 2 ;;
    -fsSL|-f|-s|-L|-fsSL) shift ;;
    *) url="$1"; shift ;;
  esac
done
base="\${url##*/}"
if [ -f "$CASE_DIR/fail-curl" ]; then echo "curl: simulated 404" >&2; exit 22; fi
if [ -f "$CASE_DIR/pub-$base" ]; then cat "$CASE_DIR/pub-$base" > "$out"; exit 0; fi
echo "curl: simulated 404 $url" >&2
exit 22
`;

const TEST_KEYS = crypto.generateKeyPairSync('ed25519');
const TEST_PUB_B64 = TEST_KEYS.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64');
const FEED_BASE_TEST = 'https://github.com/BAXUIE/alma/releases/latest/download/';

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
function makeStoreZip(entries) {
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

function appEntries({ version, feedBase, publicKey, mutate = null }) {
  let entries = [
    ['Alma/', Buffer.alloc(0)],
    ['Alma/Alma.exe', Buffer.from('MZ fake Alma.exe onebot.enabled OneBot v11')],
    ['Alma/app-update.yml', Buffer.from(
      "provider: generic\n" +
      `url: '${feedBase}'\n` +
      'channel: latest\n' +
      'product: alma-native-onebot\n' +
      'source: fork\n' +
      `publicKey: ${publicKey}\n`)],
    ['Alma/alma-screen.exe', Buffer.from('screen')],
    ['Alma/alma-server/VERSION', Buffer.from(`alma-server ${version}\nnode v22.24.0\nabi 127\nplatform windows/amd64\n`)],
    ['Alma/alma-server/runtime/alma-server.exe', Buffer.from('runtime')],
    ['Alma/alma-server/lib/server.mjs', Buffer.from(
      `#!/usr/bin/env node\n// alma-version: ${version}\n` +
      'const platforms=["telegram","discord","feishu","lark","dingtalk","weixin","onebot"];\n')],
    ['Alma/alma-server/go/alma-server.exe', Buffer.from('... /api/onebot/status ... onebot-media ... OneBot ...')],
    ['Alma/alma-server/resources/web/index.html', Buffer.from('<html></html>')],
    ['Alma/alma-server/lib/node_modules/', Buffer.alloc(0)],
    ['Alma/alma-server/lib/worker.worker.js', Buffer.from('worker')],
  ];
  if (mutate) entries = mutate(entries) || entries;
  return entries;
}

function writePublicFixtures(dir, ver, opts = {}) {
  const zipName = `alma-${ver}-win-x64.zip`;
  const entries = appEntries({ version: ver, feedBase: FEED_BASE_TEST, publicKey: TEST_PUB_B64, mutate: opts.mutateEntries || null });
  const zip = makeStoreZip(entries.map(([name, data]) => ({ name, data })));
  const sha512 = crypto.createHash('sha512').update(zip).digest();
  const signature = opts.badSignature
    ? crypto.sign(null, Buffer.from('not-the-zip-digest'), TEST_KEYS.privateKey).toString('base64')
    : crypto.sign(null, sha512, TEST_KEYS.privateKey).toString('base64');
  let feedText = [
    `version: ${ver}`,
    'product: alma-native-onebot',
    'files:',
    `  - url: ${zipName}`,
    `    sha512: ${sha512.toString('base64')}`,
    `    size: ${zip.length}`,
    `    signature: ${signature}`,
    `path: ${zipName}`,
    `sha512: ${sha512.toString('base64')}`,
    "releaseDate: '2026-12-28T01:02:46.320Z'",
    '',
  ].join('\n');
  if (opts.brokenFeed) feedText = feedText.replace(`version: ${ver}`, `version: ${ver}.tampered`);
  const feed = Buffer.from(feedText, 'utf8');
  fs.writeFileSync(path.join(dir, 'pub-latest.yml'), feed);
  fs.writeFileSync(path.join(dir, `pub-${zipName}`), zip);
  const wrong = Buffer.from('not-the-public-zip', 'utf8');
  const zipDigest = 'sha256:' + crypto.createHash('sha256').update(opts.brokenZipDigest ? wrong : zip).digest('hex');
  const rel = {
    id: 1,
    tag_name: 'v' + ver,
    draft: false,
    prerelease: false,
    assets: [
      { name: 'latest.yml', digest: 'sha256:' + crypto.createHash('sha256').update(feed).digest('hex') },
      { name: zipName, digest: zipDigest },
      { name: 'SHA256SUMS.txt', digest: 'sha256:' + '9'.repeat(64) },
    ],
  };
  fs.writeFileSync(path.join(dir, `reltags-v${ver}.json`), JSON.stringify(rel), 'utf8');
  const latestRel = opts.notLatest
    ? { id: 2, tag_name: opts.notLatest, draft: false, prerelease: false, assets: [] }
    : rel;
  fs.writeFileSync(path.join(dir, 'rel-latest.json'), JSON.stringify(latestRel), 'utf8');
}

function runDedup({ event = 'schedule', schedule = '', slotRuns = [], failSlot = false, slotNow = '', runs = [], artifacts = {}, zips = {}, evidenceZips = {}, repoArtifacts = null, reuseRuns = {}, reuseJobs = {}, jobLogs = {}, upstreamTag = 'v0.4.3124', upstreamSha = UPSTREAM_SHA, failJobLogs = false, failArtifacts = false, publicBroken = false, failCurl = false, badSignature = false, notLatest = null, failRuns = false, releases = PUBLISHED, failReleases = false, releaseView = null, compareStatus = null, inputs = null, failReleaseView = false } = {}) {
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
      if (spec.gateTop !== undefined) fs.writeFileSync(path.join(dir, `in-gate-top-${sha}.tsv`), spec.gateTop, 'utf8');
      if (spec.gateApp !== undefined) fs.writeFileSync(path.join(dir, `in-gate-app-${sha}.tsv`), spec.gateApp, 'utf8');
      if (spec.gateNup !== undefined) fs.writeFileSync(path.join(dir, `in-gate-nup-${sha}.tsv`), spec.gateNup, 'utf8');
    }
  }
  if (repoArtifacts !== null) fs.writeFileSync(path.join(dir, 'artifacts.json'), JSON.stringify(repoArtifacts), 'utf8');
  for (const [rid, spec] of Object.entries(reuseRuns)) fs.writeFileSync(path.join(dir, `run-${rid}.json`), JSON.stringify(spec), 'utf8');
  for (const [rid, spec] of Object.entries(reuseJobs)) fs.writeFileSync(path.join(dir, `jobs-${rid}.json`), JSON.stringify(spec), 'utf8');
  for (const [jid, text] of Object.entries(jobLogs)) fs.writeFileSync(path.join(dir, `joblog-${jid}.txt`), text, 'utf8');
  for (const [artId, ev] of Object.entries(evidenceZips)) makeEvidenceZip(dir, `art-${artId}.zip`, typeof ev === 'string' ? ev : JSON.stringify(ev));
  if (failJobLogs) fs.writeFileSync(path.join(dir, 'fail-joblogs'), '1');
  if (failArtifacts) fs.writeFileSync(path.join(dir, 'fail-artifacts'), '1');
  // fake curl + real public package fixtures for every expected version
  fs.mkdirSync(path.join(dir, 'bin'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'bin', 'curl'), FAKE_CURL.replace(/\r\n/g, '\n'), { mode: 0o755 });
  if (failCurl) fs.writeFileSync(path.join(dir, 'fail-curl'), '1');
  const upNoV = upstreamTag.replace(/^v/, '');
  const defaultManifest = JSON.stringify({
    schema: 'alma-onebot-series/1',
    patchVersion: `${upNoV}-onebot.6`,
    patchBaseVersion: upNoV,
    baseTag: upstreamTag,
    finalTree: '46b272d802c782e0198fcfce1907649bafc020d6',
  });
  const defaultManifestPath = path.join(dir, `in-manifest-${FORK_SHA}.json`);
  if (!fs.existsSync(defaultManifestPath)) fs.writeFileSync(defaultManifestPath, defaultManifest, 'utf8');
  const vers = new Set();
  for (const spec of Object.values(inputs || {})) {
    if (spec && spec.manifest) {
      try {
        const m = JSON.parse(spec.manifest);
        const full = String(m.patchVersion || '');
        const base = String(m.patchBaseVersion || '');
        if (full && base && full.startsWith(base) && full !== base) vers.add(upNoV + full.slice(base.length));
        else if (full) vers.add(full.replace(/^v/, ''));
      } catch {}
    }
  }
  vers.add(`${upNoV}-onebot.6`);
  for (const r of releases || []) {
    const m = String(r.tagName || '').match(/^(?:v)?(\d+\.\d+\.\d+-onebot\.\d+)/);
    if (m) vers.add(m[1]);
  }
  for (const ver of vers) {
    writePublicFixtures(dir, ver, { brokenZipDigest: publicBroken === true || publicBroken === ver, brokenFeed: publicBroken === 'feed-' + ver, badSignature, notLatest });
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
  if (failSlot) fs.writeFileSync(path.join(dir, 'fail-slot'), '1');
  fs.writeFileSync(path.join(dir, 'slot-runs.tsv'),
    slotRuns.map((r) => [r.id, r.status ?? 'completed', r.conclusion ?? '', r.created_at ?? isoAt(slotNow)].join('\t')).join('\n') + (slotRuns.length ? '\n' : ''));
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
    SCHEDULE: schedule,
    ONEBOT_SLOT_NOW: slotNow,
    GITHUB_RUN_ATTEMPT: '1',
    THIS_REPO: REPO,
    THIS_RUN_ID: THIS_RUN,
    FORK_SHA,
    DEFAULT_BRANCH: 'onebot/v1',
    ONEBOT_GH_WRAPPER: bashExe(),
    ONEBOT_GH_SCRIPT: path.join(dir, 'bin', 'gh').replace(/\\/g, '/'),
    FEED_BASE: FEED_BASE_TEST,
    PUBLIC_KEY: TEST_PUB_B64,
    ALMA_UPDATE_PUBKEY: TEST_PUB_B64,
    UPSTREAM_SHA: upstreamSha,
    UPSTREAM_TAG: upstreamTag,
    WORKFLOW_FILE: 'onebot-release.yml',
  };
  const p = spawnSync(bashExe(), ['case.sh'], { cwd: dir, env, encoding: 'utf8', timeout: 60000, windowsHide: true });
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

const GATE_TOP = [
  'dir\toverlay\t' + '1'.repeat(40),
  'file\trunner.mjs\t' + '2'.repeat(40),
  'file\trunner.test.mjs\t' + '3'.repeat(40),
  'file\tREADME.md\t' + '4'.repeat(40),
].join('\n') + '\n';
const GATE_APP = 'file\tdesktop_acceptance_test.go\t' + '5'.repeat(40) + '\n';
const GATE_NUP = 'file\tdesktop_acceptance_test.go\t' + '6'.repeat(40) + '\n';

function inputSet(overrides = {}) {
  return {
    manifest: manifestText,
    anchors: anchorsText,
    releaseMjs: releaseMjsText,
    workflow: wfText,
    patches: PATCHES_TSV,
    gateTop: GATE_TOP,
    gateApp: GATE_APP,
    gateNup: GATE_NUP,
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
  // Staggered catch-up checks sit 30 minutes after each primary slot.
  assert.match(wfText, /- cron: '47 22 \* \* \*'/);
  assert.match(wfText, /- cron: '47 10 \* \* \*'/);
  // The preflight guard must accept exactly the same crons the workflow declares.
  assert.match(wfText, /'17 22 \* \* \*'\|'17 10 \* \* \*'\|'47 22 \* \* \*'\|'47 10 \* \* \*'\) ;;/);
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
  assert.match(stable, /needs: \[preflight, upstream, dedup, verify, build, sign\]/);
  assert.match(stable, /needs\.preflight\.outputs\.release_channel == 'stable' && \(needs\.sign\.outputs\.signed == 'true' \|\| needs\.dedup\.outputs\.reuse == 'true'\)/);
  assert.doesNotMatch(stable, /\n\s+environment:/);
  assert.match(stable, /verify-feed/);
  assert.match(stable, /verify-stable/);
  // stable publishes through release-recovery.mjs; the module flips the draft
  // to the latest published release via the REST API (make_latest)
  assert.match(stable, /release-recovery\.mjs publish-stable/);
  const recoverySrc = fs.readFileSync(path.join(repoRoot, '.github', 'onebot', 'release-recovery.mjs'), 'utf8');
  assert.match(recoverySrc, /make_latest:\s*'true'/);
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
  const p = spawnSync(process.execPath, [releaseMjs, ...args], { encoding: 'utf8', timeout: 60000, windowsHide: true });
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

// ---------------------------------------------------------------------------
// Staggered catch-up checks (backup crons 47 22 / 47 10 UTC, 30 min after the
// primary slots). A catch-up proceeds ONLY when its primary slot has no run
// (missed trigger) or only failed runs; an active or already-succeeded slot is
// never duplicated.
// ---------------------------------------------------------------------------

const BACKUP_A = '47 22 * * *';
const BACKUP_B = '47 10 * * *';
const PRIMARY_A = '17 22 * * *';
const SLOT_NOW_A = '2026-12-27T22:47:00Z';
const SLOT_A = '2026-12-27T22:17:00Z';

test('catch-up: backup slot with no primary run (missed trigger) proceeds', () => {
  const r = runDedup({
    schedule: BACKUP_A,
    slotNow: SLOT_NOW_A,
    slotRuns: [],
    inputs: { [FORK_SHA]: { manifest: manifestText } },
  });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
  assert.equal(r.out.slot_decision, 'catchup_missed');
  assert.equal(r.out.slot, SLOT_A);
  assert.equal(r.out.primary_state, 'missing');
  assert.equal(r.out.expected_version, '0.4.3124-onebot.6');
  assert.match(r.stdout, /::warning title=slot catch-up::slot 2026-12-27T22:17:00Z has NO scheduled run \(missed trigger\)/);
  const ev = slotEvidence(r.stdout);
  assert.equal(ev.schema, 'alma-onebot-slot-evidence/1');
  assert.equal(ev.runId, THIS_RUN);
  assert.equal(ev.runAttempt, 1);
  assert.equal(ev.schedule, BACKUP_A);
  assert.equal(ev.slotUtc, SLOT_A);
  assert.equal(ev.slotDecision, 'catchup_missed');
  assert.equal(ev.primaryState, 'missing');
  assert.equal(ev.upstreamTag, 'v0.4.3124');
  assert.equal(ev.upstreamSha, UPSTREAM_SHA);
  assert.equal(ev.expectedVersion, '0.4.3124-onebot.6');
  assert.equal(ev.dedupSkip, false);
  assert.match(r.calls, /event=schedule&created=%3E%3D2026-12-27T22:07:00Z/);
});

test('catch-up: an ACTIVE primary slot is skipped, never duplicated (not a publish)', () => {
  const r = runDedup({
    schedule: BACKUP_A,
    slotNow: SLOT_NOW_A,
    slotRuns: [{ id: '7001', status: 'in_progress' }],
  });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'true');
  assert.equal(r.out.slot_decision, 'skip_active');
  assert.equal(r.out.primary_state, 'active');
  assert.equal(r.out.primary_run, '7001');
  assert.match(r.out.reason, /already has run 7001 \(in_progress\).*not a publish/);
  assert.match(r.stdout, /::notice title=slot catch-up::/);
  assert.doesNotMatch(r.calls, /release list/, 'active skip never reaches the published-release lookup');
  const ev = slotEvidence(r.stdout);
  assert.equal(ev.slotDecision, 'skip_active');
  assert.equal(ev.primaryRun, '7001');
  assert.equal(ev.dedupSkip, true);
});

test('catch-up: a queued primary slot is treated as active too', () => {
  const r = runDedup({ schedule: BACKUP_B, slotNow: '2026-12-27T10:47:00Z', slotRuns: [{ id: '7006', status: 'queued' }] });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'true');
  assert.equal(r.out.slot_decision, 'skip_active');
  assert.equal(r.out.primary_state, 'active');
});

test('catch-up: a primary slot that already succeeded (built or legit dedup) is skipped', () => {
  const r = runDedup({
    schedule: BACKUP_A,
    slotNow: SLOT_NOW_A,
    slotRuns: [{ id: '7002', status: 'completed', conclusion: 'success' }],
  });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'true');
  assert.equal(r.out.slot_decision, 'skip_succeeded');
  assert.equal(r.out.primary_state, 'success');
  assert.equal(r.out.primary_run, '7002');
  assert.match(r.out.reason, /already succeeded \(run 7002\)/);
});

test('catch-up: a failed primary slot proceeds as the one bounded retry', () => {
  const r = runDedup({
    schedule: BACKUP_A,
    slotNow: SLOT_NOW_A,
    slotRuns: [{ id: '7003', status: 'completed', conclusion: 'failure' }],
  });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
  assert.equal(r.out.slot_decision, 'catchup_failed_primary');
  assert.equal(r.out.primary_state, 'failed');
  assert.equal(r.out.primary_run, '7003');
  assert.match(r.stdout, /::warning title=slot catch-up::slot 2026-12-27T22:17:00Z primary run\(s\) failed \(7003:failure\)/);
  const ev = slotEvidence(r.stdout);
  assert.equal(ev.slotDecision, 'catchup_failed_primary');
  assert.equal(ev.dedupSkip, false);
});

test('catch-up: cancelled / timed_out primary runs also count as failed -> retry', () => {
  const r = runDedup({
    schedule: BACKUP_A,
    slotNow: SLOT_NOW_A,
    slotRuns: [
      { id: '7004', status: 'completed', conclusion: 'cancelled' },
      { id: '7005', status: 'completed', conclusion: 'timed_out' },
    ],
  });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
  assert.equal(r.out.slot_decision, 'catchup_failed_primary');
  assert.match(r.out.reason, /7004:cancelled, 7005:timed_out/);
});

test('catch-up: the current run id is never counted as its own primary', () => {
  const r = runDedup({
    schedule: BACKUP_A,
    slotNow: SLOT_NOW_A,
    slotRuns: [{ id: THIS_RUN, status: 'completed', conclusion: 'success' }],
  });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.slot_decision, 'catchup_missed');
  assert.equal(r.out.skip, 'false');
});

test('catch-up: slot lookup error proceeds (bounded retry) and warns', () => {
  const r = runDedup({ schedule: BACKUP_A, slotNow: SLOT_NOW_A, failSlot: true });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
  assert.equal(r.out.slot_decision, 'catchup_lookup_error');
  assert.equal(r.out.primary_state, 'unknown');
  assert.match(r.stdout, /::warning title=slot catch-up::could not read slot runs/);
});

test('catch-up: a backup delayed past UTC midnight still looks at the previous UTC day', () => {
  const r = runDedup({
    schedule: BACKUP_A,
    slotNow: '2026-12-28T00:20:00Z',
    slotRuns: [{ id: '7007', status: 'completed', conclusion: 'success' }],
  });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.slot, '2026-12-27T22:17:00Z');
  assert.equal(r.out.slot_decision, 'skip_succeeded');
  assert.equal(r.out.skip, 'true');
  assert.match(r.calls, /created=%3E%3D2026-12-27T22:07:00Z/);
});

test('catch-up: primary cron and manual runs never take the catch-up branch', () => {
  const p = runDedup({ schedule: PRIMARY_A, slotNow: SLOT_NOW_A, slotRuns: [{ id: '1', status: 'completed', conclusion: 'success' }] });
  assert.equal(p.status, 0, p.stderr);
  assert.equal(p.out.slot_decision, 'primary');
  assert.equal(p.out.skip, 'false');
  assert.doesNotMatch(p.calls, /created=/);
  const ev = slotEvidence(p.stdout);
  assert.equal(ev.slotDecision, 'primary');
  const m = runDedup({ event: 'workflow_dispatch', schedule: BACKUP_A, slotRuns: [] });
  assert.equal(m.status, 0, m.stderr);
  assert.equal(m.out.slot_decision, 'manual');
  assert.equal(m.calls.trim(), '');
});

test('catch-up: a missed slot that is already published is still deduped (legit dedup wins)', () => {
  const r = runEquivDedup({ schedule: BACKUP_B, slotNow: '2026-12-27T10:47:00Z', slotRuns: [] });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'true');
  assert.equal(r.out.slot_decision, 'catchup_missed');
  assert.equal(r.out.prior_run, 'v0.4.3124-onebot.6');
  assert.match(r.out.reason, /^catchup_missed \| input-equivalent published release/);
});

// ---------------------------------------------------------------------------
// Summary job: slot visibility + the release evidence contract
// (artifact release-evidence-<run_id>-<run_attempt>/evidence.json).
// ---------------------------------------------------------------------------
const SUMMARY_SCRIPT = extractStepRun('Write the run summary');

const SUMMARY_FAKE_GH = `#!/usr/bin/env bash
set -u
case "$*" in
  *"contents/.github/onebot/series-manifest.json?ref="*)
    cat "$SUMMARY_CASE/manifest.json" 2>/dev/null || exit 1
    exit 0
    ;;
  *"/actions/jobs/"*"/logs"*)
    if [ -f "$SUMMARY_CASE/fail-verify-log" ]; then echo "gh: simulated log fetch failure" >&2; exit 1; fi
    cat "$SUMMARY_CASE/verify.log" 2>/dev/null || exit 1
    exit 0
    ;;
esac
if [ -f "$SUMMARY_CASE/fail-jobs" ]; then echo "gh: simulated jobs API failure" >&2; exit 1; fi
cat "$SUMMARY_CASE/jobs.json" 2>/dev/null || echo '{"jobs":[]}'
`;

function summaryJob(name, conclusion, steps = [], htmlUrl = '') {
  return {
    id: 1,
    name,
    conclusion,
    html_url: htmlUrl,
    steps: steps.map(([sname, sconcl], i) => ({ number: i + 1, name: sname, case: 'completed', conclusion: sconcl, logs: 'TOPSECRET_LOG_TEXT' })),
  };
}

function runSummary(overrides = {}, { jobs = { total_count: 0, jobs: [] }, failJobs = false, verifyLog = null, failVerifyLog = false, manifest = null } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wf-sum-'));
  fs.writeFileSync(path.join(dir, 'summary.sh'), SUMMARY_SCRIPT + '\n', 'utf8');
  fs.mkdirSync(path.join(dir, 'bin'));
  fs.writeFileSync(path.join(dir, 'bin', 'gh'), SUMMARY_FAKE_GH.replace(/\r\n/g, '\n'), { mode: 0o755 });
  fs.writeFileSync(path.join(dir, 'jobs.json'), JSON.stringify(jobs), 'utf8');
  if (failJobs) fs.writeFileSync(path.join(dir, 'fail-jobs'), '1');
  // The real conflict-handoff script (as the sparse checkout puts it at trusted/)
  const chDst = path.join(dir, 'trusted', '.github', 'onebot', 'conflict-handoff.mjs');
  fs.mkdirSync(path.dirname(chDst), { recursive: true });
  fs.copyFileSync(path.join(repoRoot, '.github', 'onebot', 'conflict-handoff.mjs'), chDst);
  if (verifyLog !== null) fs.writeFileSync(path.join(dir, 'verify.log'), verifyLog, 'utf8');
  if (manifest !== null) fs.writeFileSync(path.join(dir, 'manifest.json'), typeof manifest === 'string' ? manifest : JSON.stringify(manifest), 'utf8');
  if (failVerifyLog) fs.writeFileSync(path.join(dir, 'fail-verify-log'), '1');
  fs.writeFileSync(path.join(dir, 'case.sh'), '#!/usr/bin/env bash\nexport PATH="$PWD/bin:$PATH"\nbash ./summary.sh\n', 'utf8');
  const env = {
    ...process.env,
    SUMMARY_CASE: dir.replace(/\\/g, '/'),
    EVENT_NAME: 'schedule',
    TRIGGER: 'schedule',
    RESULT_PREFLIGHT: 'success',
    RESULT_UPSTREAM: 'success',
    RESULT_DEDUP: 'success',
    DEDUP_SKIP: 'false',
    DEDUP_PRIOR_RUN: '',
    DEDUP_REASON: '',
    SLOT_DECISION: '',
    SLOT: '',
    PRIMARY_RUN: '',
    EXPECTED_VERSION: '',
    SCHEDULE: '',
    RUN_ATTEMPT: '1',
    HEAD_SHA: FORK_SHA,
    DEFAULT_BRANCH: 'onebot/v1',
    GH_TOKEN: 'test-token',
    GH_REPO: REPO,
    RUN_URL: 'https://github.com/BAXUIE/alma/actions/runs/424242',
    RESULT_VERIFY: 'success',
    RESULT_BUILD: 'success',
    RESULT_SIGN: 'success',
    RESULT_DRAFT: 'skipped',
    RESULT_STABLE: 'success',
    ALREADY_PUBLISHED: 'false',
    CHANNEL: 'stable',
    UPSTREAM_TAG: 'v0.4.3124',
    UPSTREAM_COMMIT: UPSTREAM_SHA,
    PATCH_VERSION: '0.4.3124-onebot.6',
    ARTIFACT: 'onebot-candidate-0.4.3124-onebot.6',
    SIGNED: 'true',
    GITHUB_STEP_SUMMARY: path.join(dir, 'summary.md'),
    GITHUB_RUN_ID: '424242',
    GITHUB_RUN_ATTEMPT: '1',
    ...overrides,
  };
  fs.writeFileSync(env.GITHUB_STEP_SUMMARY, '', 'utf8');
  const p = spawnSync(bashExe(), ['case.sh'], { cwd: dir, env, encoding: 'utf8', timeout: 60000, windowsHide: true });
  const summary = fs.existsSync(env.GITHUB_STEP_SUMMARY) ? fs.readFileSync(env.GITHUB_STEP_SUMMARY, 'utf8') : '';
  const evPath = path.join(dir, 'release-evidence', 'evidence.json');
  const raw = fs.existsSync(evPath) ? fs.readFileSync(evPath, 'utf8') : '';
  fs.rmSync(dir, { recursive: true, force: true });
  return { status: p.status, stdout: p.stdout || '', stderr: p.stderr || '', summary, raw };
}

test('summary evidence: published stable release -> decision=published with the contract fields', () => {
  const r = runSummary();
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /ONEBOT_RELEASE_EVIDENCE \{/);
  const ev = JSON.parse(r.raw);
  assert.equal(ev.schemaVersion, 1);
  assert.equal(ev.runId, '424242');
  assert.equal(typeof ev.runId, 'string');
  assert.equal(ev.runAttempt, 1);
  assert.equal(typeof ev.runAttempt, 'number');
  assert.equal(ev.headSha, FORK_SHA);
  assert.equal(ev.upstreamTag, 'v0.4.3124');
  assert.equal(ev.upstreamSha, UPSTREAM_SHA);
  assert.equal(ev.version, '0.4.3124-onebot.6');
  assert.equal(ev.channel, 'stable');
  assert.equal(ev.decision, 'published');
  assert.match(ev.reason, /published as latest/);
  assert.match(r.summary, /```json/);
  assert.match(r.summary, /release-evidence-424242-1/);
});

test('summary evidence: dedup skip -> decision=dedup with the dedup reason', () => {
  const r = runSummary({
    DEDUP_SKIP: 'true',
    DEDUP_REASON: 'input-equivalent published release v0.4.3124-onebot.6 ...',
    RESULT_VERIFY: 'skipped',
    RESULT_BUILD: 'skipped',
    RESULT_SIGN: 'skipped',
    RESULT_STABLE: 'skipped',
    PATCH_VERSION: '',
    EXPECTED_VERSION: '0.4.3124-onebot.6',
  });
  assert.equal(r.status, 0, r.stderr);
  const ev = JSON.parse(r.raw);
  assert.equal(ev.decision, 'dedup');
  assert.match(ev.reason, /input-equivalent/);
  assert.equal(ev.version, '0.4.3124-onebot.6');
});

test('summary evidence: backup skipped because the slot is ACTIVE -> decision=active, not a publish', () => {
  const r = runSummary({
    SCHEDULE: BACKUP_A,
    SLOT_DECISION: 'skip_active',
    SLOT: SLOT_A,
    PRIMARY_RUN: '7001',
    DEDUP_SKIP: 'true',
    DEDUP_REASON: 'catch-up skipped: slot 2026-12-27T22:17:00Z already has run 7001 (in_progress); an active slot is never duplicated (not a publish)',
    EXPECTED_VERSION: '0.4.3124-onebot.6',
    RESULT_VERIFY: 'skipped',
    RESULT_BUILD: 'skipped',
    RESULT_SIGN: 'skipped',
    RESULT_STABLE: 'skipped',
    PATCH_VERSION: '',
  });
  assert.equal(r.status, 0, r.stderr);
  const ev = JSON.parse(r.raw);
  assert.equal(ev.decision, 'active');
  assert.match(ev.reason, /active|in_progress/);
  assert.equal(ev.slotDecision, 'skip_active');
  assert.match(r.summary, /skipped — the slot is ACTIVE/);
  assert.match(r.summary, /NOT a successful publish/);
});

test('summary evidence: missed-trigger catch-up and failed-primary catch-up are visible in the summary', () => {
  const missed = runSummary({
    SCHEDULE: BACKUP_A,
    SLOT_DECISION: 'catchup_missed',
    SLOT: SLOT_A,
  });
  assert.equal(missed.status, 0, missed.stderr);
  assert.match(missed.summary, /the primary slot was MISSED/);
  assert.equal(JSON.parse(missed.raw).decision, 'published');
  const failed = runSummary({
    SCHEDULE: BACKUP_A,
    SLOT_DECISION: 'catchup_failed_primary',
    SLOT: SLOT_A,
    PRIMARY_RUN: '7003',
  });
  assert.equal(failed.status, 0, failed.stderr);
  assert.match(failed.summary, /primary run: `7003` \(failed\)/);
});

test('summary evidence: candidate / draft / blocked decisions', () => {
  const cand = runSummary({
    EVENT_NAME: 'workflow_dispatch',
    TRIGGER: 'manual',
    CHANNEL: 'candidate',
    SCHEDULE: '',
    RESULT_SIGN: 'skipped',
    RESULT_STABLE: 'skipped',
    SIGNED: 'false',
  });
  assert.equal(cand.status, 0, cand.stderr);
  assert.equal(JSON.parse(cand.raw).decision, 'candidate');
  const draft = runSummary({
    EVENT_NAME: 'workflow_dispatch',
    TRIGGER: 'manual',
    CHANNEL: 'draft',
    SCHEDULE: '',
    RESULT_DRAFT: 'success',
    RESULT_STABLE: 'skipped',
  });
  assert.equal(draft.status, 0, draft.stderr);
  assert.equal(JSON.parse(draft.raw).decision, 'draft');
  const blocked = runSummary({
    RESULT_VERIFY: 'failure',
    RESULT_BUILD: 'skipped',
    RESULT_SIGN: 'skipped',
    RESULT_STABLE: 'skipped',
    SIGNED: 'false',
    PATCH_VERSION: '',
  });
  assert.equal(blocked.status, 0, blocked.stderr);
  const ev = JSON.parse(blocked.raw);
  assert.equal(ev.decision, 'blocked');
  assert.match(ev.reason, /verify\(failure\)/);
  assert.match(blocked.summary, /BLOCKED/);
});

test('summary evidence: same-version already published counts as dedup', () => {
  const r = runSummary({ ALREADY_PUBLISHED: 'true' });
  assert.equal(r.status, 0, r.stderr);
  const ev = JSON.parse(r.raw);
  assert.equal(ev.decision, 'dedup');
  assert.match(ev.reason, /already published/);
});

// ---------------------------------------------------------------------------
// Failure summary: failed stage, FIRST failed step (jobs API), version, links
// — step names and links only, never log text or environment values.
// ---------------------------------------------------------------------------

const BLOCKED_BUILD = {
  RESULT_BUILD: 'failure',
  RESULT_SIGN: 'skipped',
  RESULT_STABLE: 'skipped',
  SIGNED: 'false',
  PATCH_VERSION: '',
  EXPECTED_VERSION: '0.4.3124-onebot.6',
};

function buildJobsFixture(over = {}) {
  return {
    jobs: [
      summaryJob('Preflight · trigger + inputs + publish boundary', 'success', [['Guard the trigger, inputs and publish boundary', 'success']]),
      summaryJob('Resolve official baseline · pin one commit', 'success', [['Read-only tag probe (git ls-remote --tags)', 'success']]),
      summaryJob('Dedup · skip a scheduled run with a valid existing candidate', 'success', [['Look for a reusable candidate', 'success']]),
      summaryJob('Patch source check + OneBot compat gate', 'success', [['补丁源校验 · apply the pinned OneBot patch series to the baseline', 'success']]),
      summaryJob('Windows build · candidate bundle', 'failure', [
        ['Check out the fork', 'success'],
        ['补丁源校验 · rebuild the verified tree', 'success'],
        ['Regression gate · nupdate TestFork* series (Windows)', 'success'],
        ['Native update acceptance · desktop runner on the materialized tree (Windows)', 'failure'],
        ['Name the candidate', 'skipped'],
      ], 'https://github.com/BAXUIE/alma/actions/runs/424242/job/777'),
      summaryJob('Sign the update asset · Ed25519 (protected)', 'skipped', []),
      ...(over.extraJobs ?? []),
    ],
  };
}

test('failure summary: stage, FIRST failed step, version and links — no log text', () => {
  const r = runSummary(BLOCKED_BUILD, { jobs: buildJobsFixture() });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.summary, /\| failed stage \| `build` \|/);
  assert.match(r.summary, /\| first failed step \| `Native update acceptance · desktop runner on the materialized tree \(Windows\)` \|/);
  assert.match(r.summary, /\| version \| `0\.4\.3124-onebot\.6` \|/);
  assert.match(r.summary, /\| run link \| https:\/\/github\.com\/BAXUIE\/alma\/actions\/runs\/424242 \|/);
  assert.match(r.summary, /\| failed job link \| https:\/\/github\.com\/BAXUIE\/alma\/actions\/runs\/424242\/job\/777 \|/);
  assert.match(r.summary, /no log excerpts or environment values are included here/);
  const ev = JSON.parse(r.raw);
  assert.equal(ev.decision, 'blocked');
  assert.equal(ev.failedStage, 'build');
  assert.match(ev.failedStep, /Native update acceptance/);
  assert.equal(ev.runUrl, 'https://github.com/BAXUIE/alma/actions/runs/424242');
  assert.match(r.stdout, /::error title=failure summary::stage=build step=Native update acceptance/);
  // no leaked log text from the jobs payload anywhere
  assert.ok(!r.summary.includes('TOPSECRET_LOG_TEXT'), 'summary must not contain log text');
  assert.ok(!r.raw.includes('TOPSECRET_LOG_TEXT'), 'evidence must not contain log text');
  assert.ok(!r.stdout.includes('TOPSECRET_LOG_TEXT'), 'stdout must not contain log text');
});

test('failure summary: picks the earliest failed stage in workflow order, not the API order', () => {
  const jobs = buildJobsFixture({
    extraJobs: [
      summaryJob('Sign the update asset · Ed25519 (protected)', 'failure', [['Sign the zip', 'failure']]),
    ],
  });
  jobs.jobs.unshift(summaryJob('Patch source check + OneBot compat gate', 'failure', [
    ['Workflow self-test · scheduled dedup branches + YAML wiring', 'success'],
    ['OneBot compat gate · full internal/onebot Go suite (all tests)', 'failure'],
    ['Record the verified tree', 'skipped'],
  ], 'https://github.com/BAXUIE/alma/actions/runs/424242/job/555'));
  const r = runSummary({
    RESULT_VERIFY: 'failure',
    RESULT_BUILD: 'skipped',
    RESULT_SIGN: 'skipped',
    RESULT_STABLE: 'skipped',
    SIGNED: 'false',
    PATCH_VERSION: '',
    EXPECTED_VERSION: '0.4.3124-onebot.6',
  }, { jobs });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.summary, /\| failed stage \| `verify` \|/);
  assert.match(r.summary, /\| first failed step \| `OneBot compat gate · full internal\/onebot Go suite \(all tests\)` \|/);
  assert.match(r.summary, /job\/555/);
  const ev = JSON.parse(r.raw);
  assert.equal(ev.failedStage, 'verify');
  assert.match(ev.failedStep, /full internal\/onebot Go suite/);
});

test('failure summary: jobs API error degrades to unknown, still blocked, no logs', () => {
  const r = runSummary(BLOCKED_BUILD, { failJobs: true });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.summary, /\| failed stage \| `build` \|/);
  assert.match(r.summary, /\| first failed step \| `unknown \(jobs API lookup failed\)` \|/);
  assert.match(r.summary, /\| version \| `0\.4\.3124-onebot\.6` \|/);
  const ev = JSON.parse(r.raw);
  assert.equal(ev.decision, 'blocked');
  assert.equal(ev.failedStage, 'build');
  assert.match(ev.failedStep, /jobs API lookup failed/);
});

test('failure summary: step names are markdown-safe; extra payload fields never reach the summary', () => {
  const jobs = { jobs: [
    summaryJob('Windows build · candidate bundle', 'failure', [
      ['Gate `one` | two = three', 'failure'],
    ], 'https://github.com/BAXUIE/alma/actions/runs/424242/job/888'),
  ] };
  const r = runSummary(BLOCKED_BUILD, { jobs });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.summary, /\| first failed step \| `Gate 'one' \/ two   three` \|/);
  assert.ok(!r.summary.includes('TOPSECRET_LOG_TEXT'));
});

test('failure summary: skipped / dedup / active runs have no failure summary', () => {
  for (const over of [
    { DEDUP_SKIP: 'true', DEDUP_REASON: 'x', RESULT_VERIFY: 'skipped', RESULT_BUILD: 'skipped', RESULT_SIGN: 'skipped', RESULT_STABLE: 'skipped', PATCH_VERSION: '', EXPECTED_VERSION: '0.4.3124-onebot.6' },
    { SCHEDULE: BACKUP_A, SLOT_DECISION: 'skip_active', SLOT: SLOT_A, PRIMARY_RUN: '7001', DEDUP_SKIP: 'true', DEDUP_REASON: 'active', RESULT_VERIFY: 'skipped', RESULT_BUILD: 'skipped', RESULT_SIGN: 'skipped', RESULT_STABLE: 'skipped', PATCH_VERSION: '', EXPECTED_VERSION: '0.4.3124-onebot.6' },
  ]) {
    const r = runSummary(over);
    assert.equal(r.status, 0, r.stderr);
    assert.ok(!r.summary.includes('### Failure summary'), 'no failure summary for a skip');
    const ev = JSON.parse(r.raw);
    assert.equal(ev.failedStage, '');
    assert.equal(ev.failedStep, '');
    assert.notEqual(ev.decision, 'blocked');
  }
});

// ---------------------------------------------------------------------------
// Contract regression against #70's acceptance side (release-accept.mjs):
// evidence the release workflow REALLY generated (the summary step's own
// evidence.json) is fed to the acceptance's validateEvidence().
// ---------------------------------------------------------------------------
const RELEASE_ACCEPT = path.join(repoRoot, '.github', 'onebot', 'release-accept.mjs');

function validateEvidenceWithAcceptance(raw, { runId = 424242, runAttempt = 1, headSha = FORK_SHA } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wf-acc-'));
  const file = path.join(dir, 'evidence.json');
  fs.writeFileSync(file, raw, 'utf8');
  const p = spawnSync(process.execPath, [RELEASE_ACCEPT, '--validate-evidence', file,
    '--run', String(runId), '--run-attempt', String(runAttempt), '--head-sha', headSha], { encoding: 'utf8', timeout: 60000, windowsHide: true });
  fs.rmSync(dir, { recursive: true, force: true });
  let json = null;
  try {
    json = JSON.parse((p.stdout || '').trim().split(/\r?\n/).pop());
  } catch { /* leave null */ }
  return { status: p.status, json, stdout: p.stdout || '', stderr: p.stderr || '' };
}

test('contract: evidence from every release state validates on the acceptance side; non-publish never reports published', () => {
  const cases = [
    ['published', {}],
    ['dedup', { DEDUP_SKIP: 'true', DEDUP_REASON: 'input-equivalent published release v0.4.3124-onebot.6', RESULT_VERIFY: 'skipped', RESULT_BUILD: 'skipped', RESULT_SIGN: 'skipped', RESULT_STABLE: 'skipped', PATCH_VERSION: '', EXPECTED_VERSION: '0.4.3124-onebot.6' }],
    ['candidate', { EVENT_NAME: 'workflow_dispatch', TRIGGER: 'manual', CHANNEL: 'candidate', RESULT_SIGN: 'skipped', RESULT_STABLE: 'skipped', SIGNED: 'false' }],
    ['draft', { EVENT_NAME: 'workflow_dispatch', TRIGGER: 'manual', CHANNEL: 'draft', RESULT_DRAFT: 'success', RESULT_STABLE: 'skipped' }],
    ['active', { SCHEDULE: BACKUP_A, SLOT_DECISION: 'skip_active', SLOT: SLOT_A, PRIMARY_RUN: '7001', DEDUP_SKIP: 'true', DEDUP_REASON: 'active', RESULT_VERIFY: 'skipped', RESULT_BUILD: 'skipped', RESULT_SIGN: 'skipped', RESULT_STABLE: 'skipped', PATCH_VERSION: '', EXPECTED_VERSION: '0.4.3124-onebot.6' }],
  ];
  for (const [decision, over] of cases) {
    const r = runSummary(over);
    assert.equal(r.status, 0, r.stderr);
    const ev = JSON.parse(r.raw);
    assert.equal(ev.decision, decision);
    if (decision !== 'published') assert.notEqual(ev.decision, 'published', `${decision} must not report published`);
    const v = validateEvidenceWithAcceptance(r.raw);
    assert.equal(v.status, 0, `${decision}: ${v.stdout}${v.stderr}`);
    assert.ok(v.json && v.json.valid === true, `${decision}: ${JSON.stringify(v.json)}`);
  }
  // A non-publish evidence relabelled as published is refused by the acceptance.
  const cand = runSummary(cases[2][1]);
  const tampered = JSON.parse(cand.raw);
  tampered.decision = 'published';
  const tv = validateEvidenceWithAcceptance(JSON.stringify(tampered));
  assert.equal(tv.status, 1);
  assert.ok(tv.json.problems.some((p) => /decision published belongs to channel stable, evidence says channel "candidate"/.test(p)), JSON.stringify(tv.json));
});

test('contract: acceptance refuses evidence from another run, attempt or head sha', () => {
  const r = runSummary();
  const base = validateEvidenceWithAcceptance(r.raw);
  assert.equal(base.status, 0, base.stdout + base.stderr);
  const otherRun = validateEvidenceWithAcceptance(r.raw, { runId: 5555 });
  assert.equal(otherRun.status, 1);
  assert.ok(otherRun.json.problems.some((p) => /runId is "424242", expected this run 5555/.test(p)), JSON.stringify(otherRun.json));
  const otherAttempt = validateEvidenceWithAcceptance(r.raw, { runAttempt: 2 });
  assert.equal(otherAttempt.status, 1);
  assert.ok(otherAttempt.json.problems.some((p) => /runAttempt is 1, expected this attempt 2/.test(p)), JSON.stringify(otherAttempt.json));
  const otherHead = validateEvidenceWithAcceptance(r.raw, { headSha: OTHER_SHA });
  assert.equal(otherHead.status, 1);
  assert.ok(otherHead.json.problems.some((p) => /headSha .* is not this run head/.test(p)), JSON.stringify(otherHead.json));
  // malformed / non-object evidence is refused, not crashed
  const bad = validateEvidenceWithAcceptance('[]');
  assert.equal(bad.status, 1);
  assert.ok(bad.json.problems.length > 0);
});

// ---------------------------------------------------------------------------
// Integration wiring: desktop acceptance on the Windows build tree before
// signing; no write-scope expansion; signing isolation and manual path intact.
// ---------------------------------------------------------------------------
test('wiring: native update acceptance runs on the materialized Windows build tree before sign', () => {
  const build = jobBlock('build');
  const iRebuild = build.indexOf('补丁源校验 · rebuild the verified tree');
  const iAccept = build.indexOf('Native update acceptance · desktop runner on the materialized tree (Windows)');
  const iName = build.indexOf('Name the candidate');
  assert.ok(iRebuild >= 0, 'tree rebuild step missing');
  assert.ok(iAccept > iRebuild, 'acceptance must come after the tree is materialized');
  assert.ok(iName > iAccept, 'acceptance must run before naming/building/packaging the candidate');
  const step = extractStepRun('Native update acceptance · desktop runner on the materialized tree (Windows)');
  assert.match(step, /set -euo pipefail/);
  assert.match(step, /node \.github\/onebot\/desktop-acceptance\/runner\.mjs \\\n\s+--repo \. --tree-dir onebot-tree --reuse-tree/);
  assert.match(step, /alma-desktop-acceptance\/1/);
  for (const id of ['nupdate-fork', 'nupdate-accept', 'app-accept', 'app-button']) {
    assert.ok(step.includes(`'${id}'`), `acceptance report check must require gate ${id}`);
  }
  assert.doesNotMatch(step, /--live/, 'the live probe must not gate a build');
  assert.doesNotMatch(build, /continue-on-error:\s*true/, 'acceptance failure must fail the build job');
  assert.match(jobBlock('sign'), /needs: \[preflight, upstream, verify, build\]/);
  assert.ok(fs.existsSync(path.join(repoRoot, '.github/onebot/desktop-acceptance/runner.mjs')));
  assert.ok(fs.existsSync(path.join(repoRoot, '.github/onebot/desktop-acceptance/runner.test.mjs')));
});

test('wiring: no write-scope expansion; signing isolation and manual path unchanged', () => {
  // Write scopes: only the two clean release jobs.
  assert.equal([...wfText.matchAll(/^\s+contents:\s*write\s*$/gm)].length, 2);
  assert.doesNotMatch(wfText, /^\s+actions:\s*write\s*$/m);
  const top = wfText.match(/^permissions:\n((?:  .*\n)+)/m)[1];
  assert.match(top, /contents: read/);
  assert.doesNotMatch(top, /write/);
  const readJobs = [...wfText.matchAll(/^\s+actions:\s*read\s*$/gm)].length;
  assert.equal(readJobs, 3, 'actions: read only on dedup, summary and release-stable');
  const stableRead = jobBlock('release-stable');
  assert.match(stableRead, /permissions:\s*\n\s+contents: write\s*\n\s+actions: read\s*\n/);
  assert.doesNotMatch(stableRead, /^\s+actions:\s*write\s*$/m);
  const summaryBlk = jobBlock('summary');
  assert.match(summaryBlk, /permissions:\s*\n\s+contents: read\s*\n\s+actions: read/);
  assert.doesNotMatch(summaryBlk, /:\s*write/);
  // Signing isolation unchanged.
  assert.equal([...wfText.matchAll(/^\s+environment: onebot-release-signing\s*$/gm)].length, 1);
  assert.equal([...wfText.matchAll(/secrets\.ALMA_UPDATE_SIGNING_KEY/g)].length, 1);
  const sign = jobBlock('sign');
  assert.match(sign, /github\.repository == 'BAXUIE\/alma'/);
  assert.match(sign, /github\.ref == format\('refs\/heads\/\{0\}', github\.event\.repository\.default_branch\)/);
  assert.match(sign, /needs: \[preflight, upstream, verify, build\]/);
  // Manual path unchanged.
  const onBlock = wfText.match(/^on:\n([\s\S]*?)^permissions:/m)[1];
  assert.match(onBlock, /workflow_dispatch:/);
  assert.match(onBlock, /default: v0\.4\.3123/);
  assert.match(onBlock, /default: candidate/);
  assert.match(extractStepRun('Guard the trigger, inputs and publish boundary'), /workflow_dispatch\) ;;/);
  // Schedule crons: the two primaries + the two staggered catch-up checks only.
  assert.deepEqual([...onBlock.matchAll(/- cron: '([^']+)'/g)].map((m) => m[1]),
    ['17 22 * * *', '17 10 * * *', '47 22 * * *', '47 10 * * *']);
  // Primary and catch-up schedule runs share ONE concurrency group (no cron in
  // the key): they serialise, they never build concurrently.
  assert.match(wfText, /group: onebot-candidate-\$\{\{ github\.repository \}\}-\$\{\{ github\.event_name \}\}-\$\{\{ inputs\.upstreamRef \|\| 'latest' \}\}-\$\{\{ inputs\.releaseChannel \|\| 'candidate' \}\}/);
  assert.doesNotMatch(wfText.match(/^concurrency:\n(?:  .*\n)+/m)[0], /github\.event\.schedule/);
});

test('catch-up: runs outside the slot window are ignored (no cross-day / cross-slot misjudge)', () => {
  const nextDayPrimary = runDedup({
    schedule: BACKUP_A,
    slotNow: '2026-12-28T00:20:00Z',
    slotRuns: [{ id: '7020', status: 'completed', conclusion: 'success', created_at: '2026-12-28T10:17:05Z' }],
  });
  assert.equal(nextDayPrimary.status, 0, nextDayPrimary.stderr);
  assert.equal(nextDayPrimary.out.slot, '2026-12-27T22:17:00Z');
  assert.equal(nextDayPrimary.out.slot_decision, 'catchup_missed');
  assert.equal(nextDayPrimary.out.skip, 'false');
  const preWindow = runDedup({
    schedule: BACKUP_A,
    slotNow: SLOT_NOW_A,
    slotRuns: [{ id: '7021', status: 'completed', conclusion: 'success', created_at: '2026-12-27T10:17:05Z' }],
  });
  assert.equal(preWindow.status, 0, preWindow.stderr);
  assert.equal(preWindow.out.slot_decision, 'catchup_missed');
  // in-window primary (created at the slot time) still counts as succeeded
  const inWindow = runDedup({
    schedule: BACKUP_A,
    slotNow: '2026-12-28T00:20:00Z',
    slotRuns: [{ id: '7022', status: 'completed', conclusion: 'success', created_at: '2026-12-27T22:17:30Z' }],
  });
  assert.equal(inWindow.out.slot_decision, 'skip_succeeded');
});


// ---------------------------------------------------------------------------
// Stable publish through release-recovery.mjs, draft-visible release listing,
// and summary verify-conflict handoff (#68 consumes; pending, not dispatched).
// ---------------------------------------------------------------------------
const VERIFY_PATCH_STEP = '补丁源校验 · apply the pinned OneBot patch series to the baseline';

function conflictVerifyLog({ tag = 'v0.4.3124', sha12 = UPSTREAM_SHA.slice(0, 12) } = {}) {
  return [
    '== 补丁源校验 · patch series vs .github/onebot/series-manifest.json ==',
    '  [PASS] patch 1 0001-onebot-channel.patch patch-id ae0b2690aa23',
    `::error::patch 1 (0001-onebot-channel.patch) does not apply to ${tag} (${sha12}) as written:`,
    '::error::error: patch failed: bin/alma:1063',
    '::error::error: bin/alma: patch does not apply',
    '::error::error: patch failed: server-go/internal/chatsend/chatsend.go:65',
    '::error::error: server-go/internal/chatsend/chatsend.go: patch does not apply',
    '',
  ].join('\n');
}

function verifyFailedJobs() {
  return {
    total_count: 1,
    jobs: [summaryJob('Patch source check + OneBot compat gate', 'failure', [
      ['Check out the fork', 'success'],
      [VERIFY_PATCH_STEP, 'failure'],
      ['OneBot compat gate · static anchors', 'skipped'],
    ], 'https://github.com/BAXUIE/alma/actions/runs/424242/job/51')],
  };
}

test('wiring: stable publish goes through release-recovery.mjs; verify-stable and verify-feed stay; drafts are visible via REST', () => {
  const rs = jobBlock('release-stable');
  // the original verify-stable gate and feed re-verification remain in place
  assert.match(rs, /node trusted\/\.github\/onebot\/release\.mjs verify-stable/);
  assert.match(rs, /Re-verify signature, public key, version and source of the bytes about to be published/);
  // the inline gh release writes were replaced by the recovery module CLI
  assert.doesNotMatch(rs, /gh release create/);
  assert.doesNotMatch(rs, /gh release edit/);
  assert.doesNotMatch(rs, /gh release upload/);
  assert.match(rs, /node trusted\/\.github\/onebot\/release-recovery\.mjs publish-stable/);
  assert.match(rs, /--notes-file "\$notes"/);
  assert.match(rs, /--assets-dir release-assets/);
  assert.match(rs, /--tag "\$TAG" --version "\$VERSION"/);
  assert.match(rs, /--json-out "\$GITHUB_WORKSPACE\/release-recovery\.json"/);
  // release-recovery.mjs lives under .github/onebot, covered by the sparse checkout
  assert.match(rs, /sparse-checkout: \.github\/onebot/);
  assert.equal(fs.existsSync(path.join(repoRoot, '.github', 'onebot', 'release-recovery.mjs')), true);
  // release listing for the anti-rollback gate uses the REST API so drafts are
  // visible (gh release list hides drafts; gh 2.103 has no --include-drafts)
  assert.doesNotMatch(rs, /^\s+gh release list/m);
  assert.match(rs, /gh api "repos\/\$GITHUB_REPOSITORY\/releases\?per_page=100"/);
  assert.match(rs, /isDraft: \.draft/);
  // dedup also lists via REST (drafts stay "not published")
  assert.doesNotMatch(jobBlock('dedup'), /^\s+gh release list/m);
  assert.match(jobBlock('dedup'), /gh api "repos\/\$THIS_REPO\/releases\?per_page=100"/);
  // no extra write scope: still exactly two contents: write jobs
  assert.equal([...wfText.matchAll(/^\s+contents:\s*write\s*$/gm)].length, 2);
  assert.equal([...wfText.matchAll(/secrets\.ALMA_UPDATE_SIGNING_KEY/g)].length, 1);
});

test('wiring: summary checks out conflict-handoff.mjs via sparse checkout and records the conflict fields only for verify', () => {
  const sm = jobBlock('summary');
  assert.match(sm, /uses: actions\/checkout@11bd71901bbe5b1630ceea73d27597364c9af683/);
  assert.match(sm, /sparse-checkout: \.github\/onebot/);
  assert.match(sm, /path: trusted/);
  assert.match(sm, /persist-credentials: false/);
  assert.match(SUMMARY_SCRIPT, /trusted\/\.github\/onebot\/conflict-handoff\.mjs/);
  assert.match(SUMMARY_SCRIPT, /--failed_stage.*verify|"\$failed_stage" = "verify"/);
  assert.match(SUMMARY_SCRIPT, /补丁源校验\*/);
  assert.match(SUMMARY_SCRIPT, /ONEBOT_CONFLICT_HANDOFF/);
  for (const f of ['conflictDetected', 'conflictHandoff', 'conflictDedupeKey', 'conflictFiles', 'conflictStatus']) {
    assert.match(SUMMARY_SCRIPT, new RegExp(`"${f}"\\s*:`), `evidence must carry ${f}`);
  }
  // summary wording stays pending — nothing claims a DS dispatch happened
  assert.match(SUMMARY_SCRIPT, /pending — nothing is dispatched here/);
  assert.doesNotMatch(SUMMARY_SCRIPT, /已派\s?DS|DS (has been )?(dispatched|started|invoked)/i);
});

test('summary conflict: a REAL verify patch-replay conflict yields the structured handoff fields (pending, dedupe key = upstreamSha)', () => {
  const r = runSummary({
    RESULT_VERIFY: 'failure',
    RESULT_BUILD: 'skipped',
    RESULT_SIGN: 'skipped',
    RESULT_STABLE: 'skipped',
    UPSTREAM_TAG: 'v0.4.3124',
    UPSTREAM_COMMIT: UPSTREAM_SHA,
    PATCH_VERSION: '0.4.3124-onebot.6',
  }, { jobs: verifyFailedJobs(), verifyLog: conflictVerifyLog() });
  assert.equal(r.status, 0, r.stderr);
  const ev = JSON.parse(r.raw);
  assert.equal(ev.decision, 'blocked');
  assert.equal(ev.failedStage, 'verify');
  assert.equal(ev.conflictDetected, true, r.stdout + ' | ' + r.stderr);
  assert.equal(ev.conflictHandoff, 'handoff');
  assert.equal(ev.conflictDedupeKey, UPSTREAM_SHA);
  assert.equal(ev.conflictStatus, 'pending');
  assert.ok(Array.isArray(ev.conflictFiles));
  assert.deepEqual([...ev.conflictFiles].sort(), ['bin/alma', 'server-go/internal/chatsend/chatsend.go']);
  assert.match(r.stdout, /ONEBOT_CONFLICT_HANDOFF /);
  assert.match(r.summary, /\| conflict detected \| `true` \|/);
  assert.match(r.summary, /pending — nothing is dispatched here; #68 consumes this and dedupes by upstream sha/);
  assert.match(r.summary, /conflict dedupe key \(upstream sha\)/);
  // no raw log text leaks into the summary or evidence
  assert.doesNotMatch(r.summary, /patch failed: bin\/alma:1063/);
  assert.doesNotMatch(r.raw, /patch failed: bin\/alma/);
});

test('summary conflict: non-conflict verify failures and dark logs stay none/0 (never reported as a conflict)', () => {
  // verify failed at a different step -> conflict-handoff is not even invoked
  const other = runSummary({
    RESULT_VERIFY: 'failure', RESULT_BUILD: 'skipped', RESULT_SIGN: 'skipped', RESULT_STABLE: 'skipped',
  }, {
    jobs: { total_count: 1, jobs: [summaryJob('Patch source check + OneBot compat gate', 'failure', [
      ['OneBot compat gate · full internal/onebot Go suite (all tests)', 'failure'],
    ])] },
    verifyLog: conflictVerifyLog(),
  });
  assert.equal(other.status, 0, other.stderr);
  let ev = JSON.parse(other.raw);
  assert.equal(ev.conflictDetected, false);
  assert.equal(ev.conflictHandoff, 'none');
  assert.equal(ev.conflictDedupeKey, '');
  assert.deepEqual(ev.conflictFiles, []);
  assert.equal(ev.conflictStatus, '');
  assert.doesNotMatch(other.summary, /conflict detected/);

  // the patch step failed but the log carries no conflict header -> none
  const clean = runSummary({
    RESULT_VERIFY: 'failure', RESULT_BUILD: 'skipped', RESULT_SIGN: 'skipped', RESULT_STABLE: 'skipped',
    UPSTREAM_TAG: 'v0.4.3124', UPSTREAM_COMMIT: UPSTREAM_SHA,
  }, { jobs: verifyFailedJobs(), verifyLog: '::error::verify-series failed: tree mismatch\n' });
  assert.equal(clean.status, 0, clean.stderr);
  ev = JSON.parse(clean.raw);
  assert.equal(ev.conflictDetected, false);
  assert.equal(ev.conflictHandoff, 'none');
  assert.equal(ev.conflictDedupeKey, '');

  // conflict header naming a DIFFERENT upstream sha -> refused, not a conflict
  const wrong = runSummary({
    RESULT_VERIFY: 'failure', RESULT_BUILD: 'skipped', RESULT_SIGN: 'skipped', RESULT_STABLE: 'skipped',
    UPSTREAM_TAG: 'v0.4.3124', UPSTREAM_COMMIT: UPSTREAM_SHA,
  }, { jobs: verifyFailedJobs(), verifyLog: conflictVerifyLog({ sha12: OTHER_SHA.slice(0, 12) }) });
  assert.equal(wrong.status, 0, wrong.stderr);
  ev = JSON.parse(wrong.raw);
  assert.equal(ev.conflictDetected, false);
  assert.equal(ev.conflictHandoff, 'refuse');

  // log fetch failure degrades to none, the run is still blocked and the summary works
  const dark = runSummary({
    RESULT_VERIFY: 'failure', RESULT_BUILD: 'skipped', RESULT_SIGN: 'skipped', RESULT_STABLE: 'skipped',
  }, { jobs: verifyFailedJobs(), failVerifyLog: true });
  assert.equal(dark.status, 0, dark.stderr);
  ev = JSON.parse(dark.raw);
  assert.equal(ev.decision, 'blocked');
  assert.equal(ev.conflictDetected, false);
  assert.equal(ev.conflictHandoff, 'none');
});

test('summary conflict: normal stable publish / dedup / active runs carry no conflict fields and no handoff', () => {
  for (const over of [
    {},
    { DEDUP_SKIP: 'true', DEDUP_REASON: 'dedup', RESULT_VERIFY: 'skipped', RESULT_BUILD: 'skipped', RESULT_SIGN: 'skipped', RESULT_STABLE: 'skipped' },
  ]) {
    const r = runSummary(over);
    assert.equal(r.status, 0, r.stderr);
    const ev = JSON.parse(r.raw);
    assert.equal(ev.conflictDetected, false);
    assert.equal(ev.conflictHandoff, 'none');
    assert.equal(ev.conflictDedupeKey, '');
    assert.deepEqual(ev.conflictFiles, []);
    assert.equal(ev.conflictStatus, '');
    assert.doesNotMatch(r.summary, /conflict detected/);
    assert.doesNotMatch(r.stdout, /ONEBOT_CONFLICT_HANDOFF/);
  }
});


// ---------------------------------------------------------------------------
// Cross-run reuse of an already-signed artifact (publish-phase failure only).
// 3155 scenario: 0.4.3155-onebot.6 failed in publish (recovery module), next
// schedule may reuse its signed artifact ONLY when every input incl. the
// Windows desktop-acceptance gate tests is byte-identical.
// ---------------------------------------------------------------------------
const EV_VER = '0.4.3155-onebot.6';
const EV_UP_TAG = 'v0.4.3155';
const EV_ART = 'onebot-release-assets-0.4.3155-onebot.6';
const REUSE_RUN_ID = '811';
const manifestText3155 = JSON.stringify({
  schema: 'alma-onebot-series/1',
  patchVersion: '0.4.3155-onebot.6',
  patchBaseVersion: '0.4.3155',
  baseTag: 'v0.4.3155',
  finalTree: '46b272d802c782e0198fcfce1907649bafc020d6',
});

function reuseEvidence(over = {}) {
  return {
    schemaVersion: 1,
    runId: REUSE_RUN_ID,
    runAttempt: 1,
    headSha: REL_SHA,
    upstreamTag: EV_UP_TAG,
    upstreamSha: UPSTREAM_SHA,
    version: EV_VER,
    channel: 'stable',
    decision: 'blocked',
    reason: 'blocked: release-stable(failure)',
    ...over,
  };
}

function publishOkLog() {
  return 'node trusted/.github/onebot/release-recovery.mjs publish-stable ...\n' +
    '::error title=release recovery failed::stage=publish kind=network status=502 target=' + REL_SHA + ' branch=onebot/v1 branchMoved=false kept=alma-0.4.3155-onebot.6-win-x64.zip\n' +
    'RELEASE_RECOVERY_RESULT {"ok":false,"kind":"network","failedAt":"publish","httpStatus":502}\n';
}

function publish403Log() {
  return 'node trusted/.github/onebot/release-recovery.mjs publish-stable ...\n' +
    '::error title=release recovery failed::stage=publish kind=permission status=403 target=' + REL_SHA + ' branch=onebot/v1 branchMoved=false kept=alma-0.4.3155-onebot.6-win-x64.zip\n' +
    'RELEASE_RECOVERY_RESULT {"ok":false,"kind":"permission","failedAt":"publish","httpStatus":403}\n';
}

function reuseFixture(over = {}) {
  const rid = over.runId ?? REUSE_RUN_ID;
  const attempt = over.attempt ?? 1;
  const artId = over.artId ?? '901';
  const evArtId = over.evArtId ?? '902';
  const headSha = over.headSha ?? REL_SHA;
  const run = {
    id: Number(rid),
    run_attempt: attempt,
    head_sha: headSha,
    head_branch: over.headBranch ?? 'onebot/v1',
    event: over.event ?? 'schedule',
    path: over.path ?? '.github/workflows/onebot-release.yml',
    conclusion: over.conclusion ?? 'failure',
    repository: { full_name: over.repo ?? REPO },
    head_repository: { full_name: over.headRepo ?? REPO },
    ...(over.run || {}),
  };
  const steps = over.steps ?? [
    ['Check out the release script from the default branch only', 'success'],
    ['Download the SIGNED release assets artifact', 'success'],
    ['Re-verify signature, public key, version and source of the bytes about to be published', 'success'],
    ['Anti-rollback + same-version gate against published releases', 'success'],
    ['Publish the release as the latest Release (latest feed)', over.publishStep ?? 'failure'],
    ['Verify the published latest feed serves these exact bytes', 'skipped'],
  ];
  const jobs = {
    total_count: 8,
    jobs: [
      summaryJob('Preflight · trigger + inputs + publish boundary', over.preflight ?? 'success'),
      summaryJob('Resolve official baseline · pin one commit', over.upstream ?? 'success'),
      summaryJob('Dedup · skip a scheduled run with a valid existing candidate', over.dedupJob ?? 'success'),
      summaryJob('Patch source check + OneBot compat gate', over.verify ?? 'success'),
      summaryJob('Windows build · candidate bundle', over.build ?? 'success'),
      summaryJob('Sign the update asset · Ed25519 (protected)', over.sign ?? 'success'),
      summaryJob('Draft Release (asset boundary)', over.draft ?? 'skipped'),
      summaryJob('Publish stable release (latest feed)', over.stable ?? 'failure', steps),
    ],
  };
  jobs.jobs[7].id = Number(over.stableJobId ?? '71');
  const artifact = {
    id: artId,
    name: over.artifactName ?? EV_ART,
    expired: over.expired ?? false,
    expires_at: over.expiresAt ?? futureIso(7),
    created_at: over.createdAt ?? '2026-12-28T00:00:00Z',
    workflow_run: { id: Number(rid), head_sha: headSha },
  };
  const ev = over.evidence !== undefined ? over.evidence : reuseEvidence({ runId: rid, runAttempt: attempt, headSha });
  const evName = over.evName ?? `release-evidence-${rid}-${attempt}`;
  const evArts = [{ id: evArtId, name: evName, expired: over.evExpired ?? false, expires_at: futureIso(7) }];
  const publishJobId = over.stableJobId ?? '71';
  const base = {
    upstreamTag: EV_UP_TAG,
    upstreamSha: UPSTREAM_SHA,
    releases: [],
    runs: [],
    releaseView: null,
    inputs: { [REL_SHA]: inputSet({ manifest: manifestText3155 }), [FORK_SHA]: inputSet({ manifest: manifestText3155 }) },
    repoArtifacts: { total_count: 1, artifacts: [artifact] },
    reuseRuns: { [rid]: run },
    reuseJobs: { [rid]: jobs },
    jobLogs: { [publishJobId]: over.jobLog !== undefined ? over.jobLog : publishOkLog() },
    artifacts: { [rid]: evArts },
    evidenceZips: { [evArtId]: ev },
  };
  if (over.evidence === null) {
    base.artifacts = { [rid]: [] };
    base.evidenceZips = {};
  }
  if (over.artifactsInRepo !== undefined) base.repoArtifacts = over.artifactsInRepo;
  return { ...base, ...(over.runDedup || {}) };
}

test('reuse: 0.4.3155-onebot.6 signed artifact from a publish-phase failure is reused before rebuilding', () => {
  const r = runDedup(reuseFixture());
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'true', `skip=${r.out.skip} reason=${r.out.reason} reuse=${r.out.reuse}`);
  assert.equal(r.out.reuse, 'true');
  assert.equal(r.out.reuse_run, REUSE_RUN_ID);
  assert.equal(r.out.reuse_artifact, EV_ART);
  assert.equal(r.out.release_tag, 'v' + EV_VER);
  assert.equal(r.out.expected_version, EV_VER);
  assert.equal(r.out.expected_tree, '46b272d802c782e0198fcfce1907649bafc020d6');
  assert.equal(r.out.slot_decision, 'primary');
  assert.match(r.out.reason, /reuse-signed/);
  const ev = slotEvidence(r.stdout);
  assert.equal(ev.reuse, true);
  assert.equal(ev.reuseRun, REUSE_RUN_ID);
  assert.equal(ev.reuseArtifact, EV_ART);
  assert.doesNotMatch(r.calls, /workflows\/onebot-release\.yml\/runs\?head_sha/);
  assert.match(r.calls, /actions\/jobs\/71\/logs/);
});

test('reuse: 3155 cannot bypass a newly added Windows desktop-acceptance test (gate change blocks reuse AND published-input dedup)', () => {
  const newWinTest = { gateApp: GATE_APP + 'file\\tnew_windows_gate_test.go\\t' + '7'.repeat(40) + '\\n' };
  const headGateChanged = { manifest: manifestText3155, ...newWinTest };
  const relGate = { manifest: manifestText3155 };
  let r = runDedup(reuseFixture({
    runDedup: { inputs: { [REL_SHA]: inputSet(relGate), [FORK_SHA]: inputSet(headGateChanged) } },
  }));
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.reuse, 'false', 'a changed Windows gate test must block reuse');
  assert.equal(r.out.skip, 'false');
  assert.match(r.stdout, /reuse candidate run 811 rejected: build\/sign\/gate inputs differ/);
  // the same gate difference also blocks the input-equivalent published-release skip
  const pub = [{ tagName: 'v' + EV_VER, isDraft: false, isPrerelease: false }];
  r = runDedup({
    releases: pub,
    runs: [],
    releaseView: releaseView({ tagName: 'v' + EV_VER, body: `Built on official upstream \`${EV_UP_TAG}\` (\`${UPSTREAM_SHA}\`)\n` }),
    compareStatus: 'ahead',
    upstreamTag: EV_UP_TAG,
    inputs: { [REL_SHA]: inputSet(relGate), [FORK_SHA]: inputSet(headGateChanged) },
  });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false', 'new Windows test must also block the published input-equivalent skip');
  // sanity: identical gates still allow the reuse
  r = runDedup(reuseFixture());
  assert.equal(r.out.reuse, 'true');
});

test('reuse: a source run whose publish failed with 403 permission is NOT reused — no loop on the old target', () => {
  const r = runDedup(reuseFixture({ jobLog: publish403Log() }));
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.reuse, 'false');
  assert.equal(r.out.skip, 'false');
  assert.match(r.stdout + r.stderr, /permission error \(HTTP 403\/401\)/);
  // and the run does not silently skip: the full build path is taken
  assert.match(r.out.reason, /manual run|dedup does not apply|rebuilding/);
});

test('reuse: permission-denied lookups fall back to a full build (log 403, artifacts list 403, log unreadable)', () => {
  // 1) publish job log cannot be read (403) -> cannot rule out permission failure -> no reuse
  let r = runDedup(reuseFixture({ runDedup: { failJobLogs: true } }));
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.reuse, 'false');
  assert.equal(r.out.skip, 'false');
  assert.match(r.stdout + r.stderr, /publish job log unreadable or permission denied/);
  // 2) artifacts list is 403 -> fallback to full build, no crash, no skip
  r = runDedup(reuseFixture({ runDedup: { failArtifacts: true } }));
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.reuse, 'false');
  assert.equal(r.out.skip, 'false');
  assert.match(r.stdout + r.stderr, /artifacts list unreadable or permission denied/);
  // 3) a source run with no log at all (job id missing) still cannot be audited -> log fetch fails -> no reuse
  r = runDedup(reuseFixture({ jobLog: '' }));
  assert.equal(r.out.reuse, 'false');
  assert.equal(r.out.skip, 'false');
});

test('reuse: expired artifact, missing/expired evidence, already published version and manual runs are refused', () => {
  let r = runDedup(reuseFixture({ expired: true }));
  assert.equal(r.out.reuse, 'false');
  assert.equal(r.out.skip, 'false');
  r = runDedup(reuseFixture({ expiresAt: pastIso(1) }));
  assert.equal(r.out.reuse, 'false');
  r = runDedup(reuseFixture({ evidence: null }));
  assert.equal(r.out.reuse, 'false');
  r = runDedup(reuseFixture({ evExpired: true }));
  assert.equal(r.out.reuse, 'false');
  r = runDedup(reuseFixture({ evName: 'release-evidence-811-9' }));
  assert.equal(r.out.reuse, 'false');
  r = runDedup(reuseFixture({ runDedup: { releases: [{ tagName: 'v' + EV_VER, isDraft: false, isPrerelease: false }] } }));
  assert.equal(r.out.reuse, 'false');
  assert.doesNotMatch(r.calls, /actions\/artifacts\?/);
  r = runDedup(reuseFixture({ runDedup: { event: 'workflow_dispatch' } }));
  assert.equal(r.out.reuse, 'false');
  assert.equal(r.out.skip, 'false');
  r = runDedup(reuseFixture({ artifactsInRepo: { total_count: 0, artifacts: [] } }));
  assert.equal(r.out.reuse, 'false');
  assert.equal(r.out.skip, 'false');
});

test('reuse: source run must be this repo/workflow, scheduled, on the trusted default branch, with sign success and only the publish phase failing', () => {
  const variants = [
    { repo: 'someone/else' },
    { headRepo: 'someone/else' },
    { path: '.github/workflows/other.yml' },
    { event: 'workflow_dispatch' },
    { headBranch: 'feature/x' },
    { conclusion: 'success' },
    { sign: 'failure' },
    { build: 'failure' },
    { stable: 'skipped' },
    { draft: 'failure' },
    { publishStep: 'skipped' },
    { steps: [['Re-verify signature, public key, version and source of the bytes about to be published', 'failure'], ['Publish the release as the latest Release (latest feed)', 'skipped']] },
    { steps: [['Anti-rollback + same-version gate against published releases', 'failure'], ['Publish the release as the latest Release (latest feed)', 'skipped']] },
  ];
  for (const v of variants) {
    const r = runDedup(reuseFixture(v));
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.out.reuse, 'false', JSON.stringify(v));
    assert.equal(r.out.skip, 'false', JSON.stringify(v));
  }
});

test('reuse: evidence must prove runId/runAttempt/headSha/upstreamTag/upstreamSha/version and decision=blocked', () => {
  const variants = [
    { schemaVersion: 2 },
    { runId: '999' },
    { runAttempt: 2 },
    { headSha: OTHER_SHA },
    { upstreamTag: 'v0.4.3125' },
    { upstreamSha: OTHER_SHA },
    { version: '0.4.3154-onebot.6' },
    { decision: 'published' },
    { decision: 'dedup' },
    { decision: 'active' },
  ];
  for (const v of variants) {
    const r = runDedup(reuseFixture({ evidence: reuseEvidence(v) }));
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.out.reuse, 'false', JSON.stringify(v));
    assert.equal(r.out.skip, 'false', JSON.stringify(v));
  }
  const bad = runDedup(reuseFixture({ evidence: '{not json' }));
  assert.equal(bad.out.reuse, 'false');
});

test('summary: reuse + stable success is recorded as published (reused signed artifact); stable failure stays blocked; already published stays dedup', () => {
  const base = {
    DEDUP_SKIP: 'true',
    DEDUP_REASON: 'reuse-signed: signed artifact ...',
    REUSE: 'true',
    REUSE_RUN: REUSE_RUN_ID,
    REUSE_ARTIFACT: EV_ART,
    EXPECTED_VERSION: EV_VER,
    RESULT_VERIFY: 'skipped',
    RESULT_BUILD: 'skipped',
    RESULT_SIGN: 'skipped',
    RESULT_STABLE: 'success',
    PATCH_VERSION: '',
    ALREADY_PUBLISHED: 'false',
    UPSTREAM_TAG: EV_UP_TAG,
    UPSTREAM_COMMIT: UPSTREAM_SHA,
  };
  let r = runSummary(base);
  assert.equal(r.status, 0, r.stderr);
  let ev = JSON.parse(r.raw);
  assert.equal(ev.decision, 'published');
  assert.match(ev.reason, /reused signed artifact/);
  assert.equal(ev.reuse, true);
  assert.equal(ev.reuseRun, REUSE_RUN_ID);
  assert.equal(ev.reuseArtifact, EV_ART);
  assert.match(r.summary, /Reused a signed artifact/);
  assert.match(r.summary, /reused signed artifact \| `onebot-release-assets-0.4.3155-onebot.6` from run `811`/);
  assert.match(r.summary, /published through release-recovery\.mjs/);
  const v = validateEvidenceWithAcceptance(r.raw);
  assert.equal(v.status, 0, v.stdout + v.stderr);
  // stable failure on the reuse path -> blocked, never published
  r = runSummary({ ...base, RESULT_STABLE: 'failure' });
  ev = JSON.parse(r.raw);
  assert.equal(ev.decision, 'blocked');
  assert.match(ev.reason, /release-stable\(failure\)/);
  // already published -> dedup, no reuse banner
  r = runSummary({ ...base, ALREADY_PUBLISHED: 'true' });
  ev = JSON.parse(r.raw);
  assert.equal(ev.decision, 'dedup');
  assert.doesNotMatch(r.summary, /Reused a signed artifact/);
});

test('wiring: reuse keeps release-recovery publish, the original verify-stable gate, read-only permissions and the gate fingerprint', () => {
  const rs = jobBlock('release-stable');
  assert.match(rs, /needs\.sign\.outputs\.signed == 'true' \|\| needs\.dedup\.outputs\.reuse == 'true'/);
  assert.match(rs, /permissions:\n      contents: write\n      actions: read\n/);
  assert.match(rs, /Download the SIGNED release assets artifact\n        if: needs\.dedup\.outputs\.reuse != 'true'/);
  assert.match(rs, /Download the SIGNED release assets artifact from the reuse run\n        if: needs\.dedup\.outputs\.reuse == 'true'/);
  assert.match(rs, /run-id: \$\{\{ needs\.dedup\.outputs\.reuse_run \}\}/);
  assert.match(rs, /github-token: \$\{\{ secrets\.GITHUB_TOKEN \}\}/);
  // latest recovery module stays the publisher; verify-stable / verify-feed stay
  assert.match(rs, /node trusted\/\.github\/onebot\/release-recovery\.mjs publish-stable/);
  assert.match(rs, /node trusted\/\.github\/onebot\/release\.mjs verify-stable/);
  assert.match(rs, /Re-verify signature, public key, version and source of the bytes about to be published/);
  assert.match(rs, /verify-feed[\s\S]*--version "\$\{\{ needs\.verify\.outputs\.patch_version \|\| needs\.dedup\.outputs\.expected_version \}\}"/);
  assert.match(rs, /Verify the published latest feed serves these exact bytes/);
  assert.match(rs, /REUSE_RUN: \$\{\{ needs\.dedup\.outputs\.reuse_run \}\}/);
  // no write scope expansion
  assert.equal([...wfText.matchAll(/^\s+contents:\s*write\s*$/gm)].length, 2);
  assert.equal([...wfText.matchAll(/secrets\.ALMA_UPDATE_SIGNING_KEY/g)].length, 1);
  const d = jobBlock('dedup');
  assert.match(d, /reuse: \$\{\{ steps\.lookup\.outputs\.reuse \}\}/);
  assert.match(d, /reuse_run: \$\{\{ steps\.lookup\.outputs\.reuse_run \}\}/);
  assert.match(d, /reuse_artifact: \$\{\{ steps\.lookup\.outputs\.reuse_artifact \}\}/);
  assert.match(d, /expected_tree: \$\{\{ steps\.lookup\.outputs\.expected_tree \}\}/);
  assert.match(DEDUP_SCRIPT, /gate_fp_of\(\)/);
  assert.match(DEDUP_SCRIPT, /contents\/\.github\/onebot\/desktop-acceptance\?ref=\$sha/);
  assert.match(DEDUP_SCRIPT, /contents\/\.github\/onebot\/desktop-acceptance\/overlay\/desktop-native\/internal\/app\?ref=\$sha/);
  assert.match(DEDUP_SCRIPT, /contents\/\.github\/onebot\/desktop-acceptance\/overlay\/desktop-native\/internal\/nupdate\?ref=\$sha/);
  assert.match(DEDUP_SCRIPT, /publish job log unreadable or permission denied/);
  assert.match(DEDUP_SCRIPT, /permission error \(HTTP 403\/401\)/);
  assert.ok(DEDUP_SCRIPT.indexOf('reuse_candidates.py') < DEDUP_SCRIPT.indexOf('# 1) Successful runs'));
  assert.match(jobBlock('summary'), /REUSE: \$\{\{ needs\.dedup\.outputs\.reuse \}\}/);
});


// ---------------------------------------------------------------------------
// Public-package re-verification (no false green), rollback denylist,
// branch-head guard before writes, full acceptance hook, verify-conflict
// empty-version evidence chain.
// ---------------------------------------------------------------------------
function runWorkflowStep(needle, { setup = null, env: extraEnv = {}, stubRecovery = false } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wf-step-'));
  let run = extractStepRun(needle);
  run = run.split('$' + '{{ github.sha }}').join('c'.repeat(40));
  fs.writeFileSync(path.join(dir, 'step.sh'),
    'export PATH="$PWD/bin:$PATH"\n' + run + '\n', 'utf8');
  fs.mkdirSync(path.join(dir, 'bin'));
  fs.writeFileSync(path.join(dir, 'bin', 'gh'), FAKE_GH.replace(/\r\n/g, '\n'), { mode: 0o755 });
  fs.writeFileSync(path.join(dir, 'bin', 'curl'), FAKE_CURL.replace(/\r\n/g, '\n'), { mode: 0o755 });
  const tr = path.join(dir, 'trusted', '.github', 'onebot');
  fs.mkdirSync(tr, { recursive: true });
  fs.copyFileSync(path.join(repoRoot, '.github', 'onebot', 'release.mjs'), path.join(tr, 'release.mjs'));
  if (stubRecovery) {
    fs.writeFileSync(path.join(tr, 'release-recovery.mjs'), `import fs from 'node:fs';
const a = process.argv.slice(2);
fs.writeFileSync(process.env.STUB_LOG, JSON.stringify(a));
const i = a.indexOf('--json-out');
if (i >= 0) fs.writeFileSync(a[i + 1], JSON.stringify({ ok: process.env.STUB_RB_OK === '1', outcome: process.env.STUB_RB_OK === '1' ? 'rolled-back' : 'failed' }));
process.exit(process.env.STUB_RB_OK === '1' ? 0 : 1);
`, 'utf8');
  }
  // fixtures live in a separate dir so step redirections (e.g. > releases.json)
  // in the cwd can never truncate the fixtures the fake gh serves.
  const fix = path.join(dir, 'fixtures');
  fs.mkdirSync(fix, { recursive: true });
  const env = {
    ...process.env,
    CASE_DIR: fix.replace(/\\/g, '/'),
    SUMMARY_CASE: fix.replace(/\\/g, '/'),
    GH_TOKEN: 'test-token',
    GITHUB_REPOSITORY: REPO,
    GITHUB_OUTPUT: path.join(dir, 'gh_output'),
    GITHUB_WORKSPACE: dir.replace(/\\/g, '/'),
    STUB_LOG: path.join(fix, 'stub-args.json'),
    FEED_BASE: FEED_BASE_TEST,
    PUBLIC_KEY: TEST_PUB_B64,
    ALMA_UPDATE_PUBKEY: TEST_PUB_B64,
    DEFAULT_BRANCH: 'onebot/v1',
    ...extraEnv,
  };
  if (setup) setup(fix, env);
  const r = spawnSync(bashExe(), ['step.sh'], { cwd: dir, env, encoding: 'utf8', windowsHide: true });
  const calls = fs.existsSync(path.join(fix, 'calls.log')) ? fs.readFileSync(path.join(fix, 'calls.log'), 'utf8') : '';
  const ghOut = fs.existsSync(path.join(dir, 'gh_output')) ? fs.readFileSync(path.join(dir, 'gh_output'), 'utf8') : '';
  return { status: r.status, stdout: r.stdout || '', stderr: r.stderr || '', calls, ghOut, fixtureDir: fix, workDir: dir };
}

test('dedup: public package re-verification failure blocks candidate AND input-equivalent skip (no false green)', () => {
  let r = runEquivDedup({ publicBroken: true });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false', 'broken public package must never yield a green dedup skip');
  assert.match(r.out.reason, /REAL public package re-verification failed/);
  r = runDedup({
    runs: [{ id: '111' }], artifacts: { 111: [ART()] }, zips: { 501: manifest(UPSTREAM_SHA) },
    publicBroken: true,
  });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false');
  assert.match(r.out.reason, /REAL public package re-verification failed/);
  r = runEquivDedup({ publicBroken: 'feed-0.4.3124-onebot.6' });
  assert.equal(r.out.skip, 'false');
  r = runEquivDedup({ failCurl: true });
  assert.equal(r.out.skip, 'false');
  r = runDedup({
    schedule: BACKUP_A, slotNow: SLOT_NOW_A,
    slotRuns: [{ id: '7007', status: 'completed', conclusion: 'success' }],
    publicBroken: true,
  });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.slot_decision, 'skip_succeeded');
  assert.equal(r.out.skip, 'false');
  assert.match(r.out.reason, /REAL public package re-verification failed/);
});

test('dedup: same-version skip requires a TRUSTED Ed25519 signature and the version must be the CURRENT latest (non-latest published same version is never auto-promoted)', () => {
  // bad signature with an otherwise valid feed/digests => no skip
  let r = runEquivDedup({ badSignature: true });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out.skip, 'false', 'a feed whose signature does not verify with ALMA_UPDATE_PUBKEY must not be accepted');
  assert.match(r.out.reason, /REAL public package re-verification failed/);
  // published release exists for the version but releases/latest is another (older) version => no skip / no promotion
  r = runEquivDedup({ notLatest: 'v0.4.3123-onebot.6' });
  assert.equal(r.out.skip, 'false');
  assert.match(r.out.reason, /REAL public package re-verification failed/);
  // candidate-artifact path: non-latest also refuses
  r = runDedup({
    runs: [{ id: '111' }], artifacts: { 111: [ART()] }, zips: { 501: manifest(UPSTREAM_SHA) },
    notLatest: 'v0.4.3123-onebot.6',
  });
  assert.equal(r.out.skip, 'false');
  // catch-up skip_succeeded: non-latest also refuses
  r = runDedup({
    schedule: BACKUP_A, slotNow: SLOT_NOW_A,
    slotRuns: [{ id: '7007', status: 'completed', conclusion: 'success' }],
    notLatest: 'v0.4.3123-onebot.6',
  });
  assert.equal(r.out.skip, 'false');
});

test('gate: verify-stable still reports already_published for the same version and refuses a newer published version (anti-rollback)', () => {
  const releases = [{ tagName: 'v0.4.3124-onebot.6', isDraft: false, isPrerelease: false }];
  let r = runWorkflowStep('Anti-rollback + same-version gate against published releases', {
    env: { TAG: 'v0.4.3124-onebot.6', VERSION: '0.4.3124-onebot.6' },
    setup: (dir) => fs.writeFileSync(path.join(dir, 'releases.json'), JSON.stringify(releases), 'utf8'),
  });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.ghOut, /already_published=true/);
  r = runWorkflowStep('Anti-rollback + same-version gate against published releases', {
    env: { TAG: 'v0.4.3123-onebot.6', VERSION: '0.4.3123-onebot.6' },
    setup: (dir) => fs.writeFileSync(path.join(dir, 'releases.json'), JSON.stringify(releases), 'utf8'),
  });
  assert.notEqual(r.status, 0);
  assert.match(r.stdout + r.stderr, /anti-rollback/);
});

test('stable gate: same-version already published path re-verifies the real public package incl. trusted signature & latest (fail => red)', () => {
  const baseEnv = { TAG: 'v0.4.3124-onebot.6', VERSION: '0.4.3124-onebot.6' };
  let r = runWorkflowStep('Re-verify the real public package (same version already published)', {
    env: baseEnv,
    setup: (dir) => writePublicFixtures(dir, '0.4.3124-onebot.6'),
  });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /real public package re-verified with the trusted key/);
  assert.match(r.stdout + r.stderr, /signature verifies with the pinned public key/);
  r = runWorkflowStep('Re-verify the real public package (same version already published)', {
    env: baseEnv,
    setup: (dir) => writePublicFixtures(dir, '0.4.3124-onebot.6', { brokenZipDigest: true }),
  });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr + r.stdout, /::error title=public package re-verification::/);
  assert.match(r.stderr + r.stdout, /NOT green/);
  r = runWorkflowStep('Re-verify the real public package (same version already published)', {
    env: baseEnv,
    setup: (dir) => writePublicFixtures(dir, '0.4.3124-onebot.6', { badSignature: true }),
  });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr + r.stdout, /trusted Ed25519 signature/);
  r = runWorkflowStep('Re-verify the real public package (same version already published)', {
    env: baseEnv,
    setup: (dir) => writePublicFixtures(dir, '0.4.3124-onebot.6', { notLatest: 'v0.4.3123-onebot.6' }),
  });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr + r.stdout, /NOT the current latest/);
  assert.match(r.stderr + r.stdout, /never auto-promoted/);
  r = runWorkflowStep('Re-verify the real public package (same version already published)', {
    env: baseEnv,
    setup: (dir) => { fs.writeFileSync(path.join(dir, 'fail-curl'), '1'); },
  });
  assert.notEqual(r.status, 0);
});

test('403 guard: publish writes abort when the default branch head moved; the target sha is never swapped', () => {
  const sha = 'c'.repeat(40);
  let r = runWorkflowStep('Confirm the target is still the trusted default branch head', {
    env: { EXPECTED_HEAD: sha },
    setup: (dir) => fs.writeFileSync(path.join(dir, 'refhead.txt'), sha + '\n', 'utf8'),
  });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /branch head confirmed/);
  r = runWorkflowStep('Confirm the target is still the trusted default branch head', {
    env: { EXPECTED_HEAD: sha },
    setup: (dir) => fs.writeFileSync(path.join(dir, 'refhead.txt'), OTHER_SHA + '\n', 'utf8'),
  });
  assert.notEqual(r.status, 0);
  assert.match(r.stdout + r.stderr, /::error title=stable publish blocked::/);
  assert.match(r.stdout + r.stderr, /head moved/);
  assert.match(r.stdout + r.stderr, /previous published release kept/);
  assert.match(r.stdout + r.stderr, /NOT swapped/);
});

test('summary: verify conflict with an empty version fills the evidence chain from the pinned manifest', () => {
  const r = runSummary({
    RESULT_VERIFY: 'failure',
    RESULT_BUILD: 'skipped',
    RESULT_SIGN: 'skipped',
    RESULT_STABLE: 'skipped',
    PATCH_VERSION: '',
    EXPECTED_VERSION: '',
    UPSTREAM_TAG: 'v0.4.3155',
    UPSTREAM_COMMIT: UPSTREAM_SHA,
  }, {
    jobs: verifyFailedJobs(),
    verifyLog: conflictVerifyLog({ tag: 'v0.4.3155' }),
    manifest: { schema: 'alma-onebot-series/1', patchVersion: '0.4.3155-onebot.6', patchBaseVersion: '0.4.3155', baseTag: 'v0.4.3155' },
  });
  assert.equal(r.status, 0, r.stderr);
  const ev = JSON.parse(r.raw);
  assert.equal(ev.version, '0.4.3155-onebot.6', r.stdout + ' | ' + r.stderr);
  assert.equal(ev.conflictDetected, true, r.stdout + ' | ' + r.stderr);
  assert.equal(ev.conflictHandoff, 'handoff');
  assert.equal(ev.conflictDedupeKey, UPSTREAM_SHA);
  assert.equal(ev.conflictStatus, 'pending');
  assert.ok(ev.conflictFiles.includes('bin/alma'));
  // the conflict evidence keeps the complete chain: derived version + handoff fields
  assert.match(r.raw, /"version":"0\.4\.3155-onebot\.6"/);
  assert.match(r.raw, /"conflictHandoff":"handoff"/);
});

test('wiring: public re-verification with trusted key, non-latest refusal, branch-head guard, in-job acceptance + rollback-latest hook (no denylist, no scope expansion)', () => {
  assert.match(DEDUP_SCRIPT, /verify_public_package\(\)/);
  assert.match(DEDUP_SCRIPT, /pp_sig\.mjs/);
  assert.match(DEDUP_SCRIPT, /Ed25519 signature does NOT verify with the trusted ALMA_UPDATE_PUBKEY/);
  assert.match(DEDUP_SCRIPT, /releases\/latest/);
  assert.match(DEDUP_SCRIPT, /NOT the current latest/);
  assert.match(DEDUP_SCRIPT, /never auto-promoted or dedup-skipped/);
  assert.doesNotMatch(DEDUP_SCRIPT, /rollback_denied|rollback-denylist/);
  const rs = jobBlock('release-stable');
  assert.doesNotMatch(rs, /rollback-denylist|rollback_denied/);
  assert.match(rs, /Re-verify the real public package \(same version already published\)/);
  assert.match(rs, /Confirm the target is still the trusted default branch head/);
  assert.match(rs, /git\/ref\/heads\/\$DEFAULT_BRANCH/);
  // publish-stable: trusted key, feed base, json-out state file
  assert.match(rs, /ALMA_UPDATE_PUBKEY: \$\{\{ needs\.preflight\.outputs\.public_key \}\}/);
  assert.match(rs, /--public-key "\$ALMA_UPDATE_PUBKEY"/);
  assert.match(rs, /--feed-base "\$FEED_BASE"/);
  assert.match(rs, /--json-out "\$GITHUB_WORKSPACE\/release-recovery\.json"/);
  assert.match(rs, /--target-sha "\$\{\{ github\.sha \}\}"/);
  // in-job full acceptance mirrors the independent read-only acceptance checks
  assert.match(rs, /Full acceptance of the published package \(inside the publish job\)/);
  assert.match(rs, /release\.mjs verify-feed/);
  assert.match(rs, /PYPKG/);
  assert.match(rs, /\/api\/onebot\/status/);
  assert.match(rs, /alma-version: /);
  assert.match(rs, /app-update\.yml %s does not match/);
  // rollback hook calls rollback-latest ONLY for this run's published state and stays red
  assert.match(rs, /id: publishedfeed/);
  assert.match(rs, /Rollback hook after a failed post-publish check \(rollback-latest, this run's published state only\)/);
  assert.match(rs, /if: failure\(\) && \(steps\.publishedfeed\.outcome == 'failure' \|\| steps\.accept\.outcome == 'failure'\)/);
  assert.match(rs, /rollback-latest \\\n\s+--state "\$state" --feed-base "\$FEED_BASE"/);
  assert.match(rs, /outcome" != "published"/);
  assert.match(rs, /so rollback-latest is NOT called; the run stays RED/);
  assert.match(rs, /The run stays RED/);
  assert.doesNotMatch(rs, /interface pending/);
  assert.doesNotMatch(rs, /nothing claims the release was rolled back/);
  // release-recovery v2 (rollback-latest + public verify + previousStable) is present
  const rr = fs.readFileSync(path.join(repoRoot, '.github', 'onebot', 'release-recovery.mjs'), 'utf8');
  assert.match(rr, /rollback-latest --state/);
  assert.match(rr, /previousStable/);
  assert.match(rr, /--public-key/);
  assert.match(rr, /--feed-base/);
  // no permission expansion: still exactly two contents: write jobs, no actions: write
  assert.equal([...wfText.matchAll(/^\s+contents:\s*write\s*$/gm)].length, 2);
  assert.doesNotMatch(wfText, /^\s+actions:\s*write\s*$/m);
  // summary fills an empty version from the pinned manifest
  assert.match(SUMMARY_SCRIPT, /expected version is unknown|patchVersion/);
  // standalone read-only acceptance workflow is unchanged/kept
  const accWf = fs.readFileSync(path.join(repoRoot, '.github', 'workflows', 'release-acceptance.yml'), 'utf8');
  assert.match(accWf, /post-release acceptance/);
  assert.match(accWf, /contents: read/);
});

test('joint drill (real extracted steps + offline gh + signed fixture): publish args, full acceptance pass/fail, rollback-latest only for this run\'s published state, always red', () => {
  const envBase = {
    TAG: 'v0.4.3124-onebot.6',
    VERSION: '0.4.3124-onebot.6',
  };
  // 1) publish step passes the trusted key, feed base and state json-out to release-recovery v2
  let r = runWorkflowStep('Publish the release as the latest Release (latest feed)', {
    env: { ...envBase, STUB_RB_OK: '1', UPSTREAM_TAG: 'v0.4.3124', UPSTREAM_COMMIT: UPSTREAM_SHA, HEAD_SHA: 'c'.repeat(40), VERIFIED_TREE: 'd'.repeat(40), CANDIDATE_SHASUMS: 'x', ASSET_NAME: 'alma-x.zip', ASSET_SIZE: '1', FEED_NAME: 'latest.yml', FEED_SHA256: 'x', REUSE: 'false', REUSE_RUN: '', REUSE_ARTIFACT: '', REUSE_LINE: '', CHANNEL: 'stable', GITHUB_REF_NAME: 'onebot/v1', GITHUB_SHA: 'c'.repeat(40) },
    stubRecovery: true,
    setup: (dir) => {
      fs.writeFileSync(path.join(dir, 'release-assets.txt'), 'x', 'utf8');
      fs.mkdirSync(path.join(dir, '..', 'release-assets'), { recursive: true });
    },
  });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const pubArgs = JSON.parse(fs.readFileSync(path.join(r.fixtureDir, 'stub-args.json'), 'utf8'));
  assert.equal(pubArgs[0], 'publish-stable');
  assert.ok(pubArgs.includes('--public-key'));
  assert.equal(pubArgs[pubArgs.indexOf('--public-key') + 1], TEST_PUB_B64);
  assert.equal(pubArgs[pubArgs.indexOf('--feed-base') + 1], FEED_BASE_TEST);
  assert.ok(pubArgs.includes('--json-out'));
  assert.match(pubArgs[pubArgs.indexOf('--json-out') + 1], /release-recovery\.json$/);

  // 2) full acceptance step: valid signed fixture passes; a package missing the OneBot markers fails (in rollback scope)
  r = runWorkflowStep('Full acceptance of the published package (inside the publish job)', {
    env: envBase,
    setup: (dir) => writePublicFixtures(dir, '0.4.3124-onebot.6'),
  });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /post-publish full acceptance passed/);
  r = runWorkflowStep('Full acceptance of the published package (inside the publish job)', {
    env: envBase,
    setup: (dir) => writePublicFixtures(dir, '0.4.3124-onebot.6', {
      mutateEntries: (entries) => entries.map(([n, d]) => (n === 'Alma/alma-server/go/alma-server.exe' ? [n, Buffer.from('no bridge marker here')] : [n, d])),
    }),
  });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr + r.stdout, /::error title=post-publish full acceptance failed::/);
  r = runWorkflowStep('Full acceptance of the published package (inside the publish job)', {
    env: envBase,
    setup: (dir) => writePublicFixtures(dir, '0.4.3124-onebot.6', { badSignature: true }),
  });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr + r.stdout, /verify-feed with the trusted public key/);

  // 3) rollback hook: published state + later failure => rollback-latest --state release-recovery.json, stays RED
  const mkState = (dir, outcome) => fs.writeFileSync(path.join(path.dirname(dir), 'release-recovery.json'),
    JSON.stringify({ ok: outcome === 'published', outcome, release: { id: 7, tag: 'v0.4.3124-onebot.6' }, previousStable: { id: 6, tag: 'v0.4.3123-onebot.6' } }), 'utf8');
  r = runWorkflowStep('Rollback hook after a failed post-publish check', {
    env: { ...envBase, STUB_RB_OK: '1' },
    stubRecovery: true,
    setup: (dir, env) => {
      mkState(dir, 'published');
      env.STATE_FILE = (path.dirname(dir) + '/release-recovery.json').split(String.fromCharCode(92)).join('/');
    },
  });
  assert.notEqual(r.status, 0, 'rollback hook must always stay red');
  assert.match(r.stdout + r.stderr, /rolled back latest/);
  assert.match(r.stdout + r.stderr, /The run stays RED/);
  let rbArgs = JSON.parse(fs.readFileSync(path.join(r.fixtureDir, 'stub-args.json'), 'utf8'));
  assert.equal(rbArgs[0], 'rollback-latest');
  assert.ok(rbArgs.includes('--state'));
  assert.match(rbArgs[rbArgs.indexOf('--state') + 1], /release-recovery\.json$/);
  assert.equal(rbArgs[rbArgs.indexOf('--feed-base') + 1], FEED_BASE_TEST);
  // rollback-latest failure also stays red and says so
  r = runWorkflowStep('Rollback hook after a failed post-publish check', {
    env: { ...envBase, STUB_RB_OK: '0' },
    stubRecovery: true,
    setup: (dir, env) => {
      mkState(dir, 'published');
      env.STATE_FILE = (path.dirname(dir) + '/release-recovery.json').split(String.fromCharCode(92)).join('/');
    },
  });
  assert.notEqual(r.status, 0);
  assert.match(r.stdout + r.stderr, /rollback-latest FAILED/);
  // a run that did NOT publish (outcome != published) never calls rollback-latest, still red
  r = runWorkflowStep('Rollback hook after a failed post-publish check', {
    env: { ...envBase, STUB_RB_OK: '1' },
    stubRecovery: true,
    setup: (dir, env) => {
      mkState(dir, 'already-published');
      env.STATE_FILE = (path.dirname(dir) + '/release-recovery.json').split(String.fromCharCode(92)).join('/');
    },
  });
  assert.notEqual(r.status, 0);
  assert.match(r.stdout + r.stderr, /rollback skipped/);
  assert.equal(fs.existsSync(path.join(r.fixtureDir, 'stub-args.json')), false, 'rollback-latest must not be called for a non-published outcome');
});


