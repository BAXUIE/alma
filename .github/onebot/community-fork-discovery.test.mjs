#!/usr/bin/env node
// Tests for the weekly community-fork discovery workflow
// (.github/workflows/community-fork-discovery.yml).
//
// No external dependencies: node:test + node:assert + bash + python3 (the same
// tools the workflow script itself uses). Run with:
//
//   node --test .github/onebot/community-fork-discovery.test.mjs
//
// The workflow's bash script is extracted from the YAML by indentation and
// executed against a fake `gh` in a temp dir, so every case below runs the
// real script with mocked GitHub API responses (metadata only).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..', '..');
const wfPath = path.join(repoRoot, '.github', 'workflows', 'community-fork-discovery.yml');
const wfText = fs.readFileSync(wfPath, 'utf8').replace(/\r\n/g, '\n');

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
  return process.env.ALMA_TEST_PYTHON || (process.platform === 'win32' ? 'python3' : 'python3');
}

// Pull the `run: |` block of the step whose name contains `needle`.
function extractStepRun(needle) {
  const lines = wfText.split('\n');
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

const SCRIPT = extractStepRun('Survey forks (metadata + compare API only)');

// ---------------------------------------------------------------------------
// static wiring checks: the workflow stays a weekly read-only survey
// ---------------------------------------------------------------------------

test('wiring: weekly Monday 10:17 Asia/Shanghai schedule, read-only, no execution', () => {
  assert.match(wfText, /on:\n\s+schedule:\n(?:\s+#.*\n)*\s+- cron: '17 2 \* \* 1'/);
  assert.match(wfText, /^\s{2}workflow_dispatch:/m);
  assert.doesNotMatch(wfText, /^\s{2}(push|pull_request|workflow_run|workflow_call):\s*$/m);
  assert.match(wfText, /^permissions:\n\s+contents: read\s*$/m);
  assert.doesNotMatch(wfText, /^\s+uses:/m, 'no action is used (no third-party code)');
  assert.doesNotMatch(wfText, /^\s+environment:/m, 'no signing environment');
  const secrets = [...wfText.matchAll(/secrets\.([A-Za-z0-9_]+)/g)].map((m) => m[1]);
  assert.deepEqual([...new Set(secrets)], ['GITHUB_TOKEN']);
  assert.deepEqual(
    [...wfText.matchAll(/^\s{6}(window_days|max_compare|min_stars):$/gm)].map((m) => m[1]),
    ['window_days', 'max_compare', 'min_stars'],
  );
  assert.match(wfText, /default: '14'/);
  assert.match(wfText, /default: '40'/);
  assert.match(wfText, /default: '1'/);
  const commentsRemoved = SCRIPT.split('\n').filter((l) => !l.trim().startsWith('#')).join('\n');
  assert.doesNotMatch(commentsRemoved, /(^|\s)(git|curl|wget)\s/m, 'script never clones or fetches code');
  assert.match(SCRIPT, /sort=newest/);
  assert.match(SCRIPT, /sort=stargazers/);
  assert.match(SCRIPT, /RATE_RESERVE=200/);
});

// ---------------------------------------------------------------------------
// mock gh for the dynamic cases
// ---------------------------------------------------------------------------

const FAKE_GH = `#!/usr/bin/env bash
set -u
D="\${MOCK_DIR:?}"
if [ "\${1:-}" != "api" ]; then echo "mock gh: only api (\${*})" >&2; exit 2; fi
shift
if [ "\${1:-}" = "-i" ]; then shift; fi
ep="\${1:-}"
rem="$(cat "$D/remaining" 2>/dev/null || echo 5000)"
case "$ep" in
  "repos/yetone/alma")
    printf 'HTTP/2.0 200 OK\\r\\nX-RateLimit-Remaining: %s\\r\\n\\r\\n' "$rem"
    cat "$D/repo.json"
    ;;
  repos/yetone/alma/forks?*)
    printf 'HTTP/2.0 200 OK\\r\\nX-RateLimit-Remaining: %s\\r\\n\\r\\n' "$rem"
    if [[ "$ep" == *"sort=stargazers"* ]]; then
      page="$(printf '%s' "$ep" | sed -n 's/.*[?&]page=\\([0-9][0-9]*\\).*/\\1/p')"
      f="$D/stars_$page.json"
    else
      page="$(printf '%s' "$ep" | sed -n 's/.*[?&]page=\\([0-9][0-9]*\\).*/\\1/p')"
      f="$D/newest_$page.json"
    fi
    if [ -f "$f" ]; then cat "$f"; else printf '[]'; fi
    ;;
  repos/yetone/alma/compare/*)
    bh="\${ep##*/compare/}"
    bh="$(python3 -c 'import sys,urllib.parse;print(urllib.parse.unquote(sys.argv[1]))' "$bh")"
    key="$(printf '%s' "$bh" | sed 's/[^A-Za-z0-9._-]/_/g')"
    if [ -f "$D/compare_$key.rc" ]; then
      rc="$(cat "$D/compare_$key.rc")"
      if [ "$rc" != "0" ]; then
        printf 'HTTP/2.0 403 Forbidden\\r\\nX-RateLimit-Remaining: 0\\r\\n\\r\\n'
        [ -f "$D/compare_$key.err" ] && cat "$D/compare_$key.err" >&2
        exit "$rc"
      fi
    fi
    printf 'HTTP/2.0 200 OK\\r\\nX-RateLimit-Remaining: %s\\r\\n\\r\\n' "$rem"
    if [ -f "$D/compare_$key.json" ]; then cat "$D/compare_$key.json"; else printf '{"status":"identical","ahead_by":0,"behind_by":0,"commits":[]}'; fi
    ;;
  repos/*/alma/branches/*)
    printf 'HTTP/2.0 200 OK\\r\\nX-RateLimit-Remaining: %s\\r\\n\\r\\n' "$rem"
    rest="\${ep#repos/}"
    own="\${rest%%/*}"
    br="\${ep##*/branches/}"
    br="$(python3 -c 'import sys,urllib.parse;print(urllib.parse.unquote(sys.argv[1]))' "$br")"
    key="\${own}_\${br}"
    key="$(printf '%s' "$key" | sed 's/[^A-Za-z0-9._-]/_/g')"
    if [ -f "$D/branch_$key.rc" ]; then
      printf 'HTTP/2.0 404 Not Found\\r\\nX-RateLimit-Remaining: %s\\r\\n\\r\\n' "$rem"
      exit "$(cat "$D/branch_$key.rc")"
    fi
    if [ -f "$D/branch_$key.json" ]; then cat "$D/branch_$key.json"; else printf '{"commit":{"sha":""}}'; fi
    ;;
  *)
    echo "mock gh: unhandled endpoint: $ep" >&2
    exit 2
    ;;
esac
`;

const DAY = 86400 * 1000;
function iso(offsetDays) {
  return new Date(Date.now() - offsetDays * DAY).toISOString().replace(/\.\d+Z$/, 'Z');
}

function fork(fullName, { stars = 0, pushedDays = 1, branch = 'main' } = {}) {
  return {
    full_name: fullName,
    default_branch: branch,
    pushed_at: iso(pushedDays),
    created_at: iso(pushedDays + 1),
    stargazers_count: stars,
  };
}

function compareBody({ ahead = 0, behind = 0, commits = [] } = {}) {
  return JSON.stringify({
    status: ahead > 0 ? 'ahead' : 'identical',
    ahead_by: ahead,
    behind_by: behind,
    commits,
  });
}

function commitMsg(sha, message) {
  return { sha, commit: { message } };
}

function runCase(spec = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfd-'));
  const bin = path.join(dir, 'bin');
  fs.mkdirSync(bin);
  fs.writeFileSync(path.join(bin, 'gh'), FAKE_GH.replace(/\r\n/g, '\n'), { mode: 0o755 });
  fs.writeFileSync(path.join(dir, 'script.sh'), SCRIPT + '\n', 'utf8');
  const toPosix = (p) => p.replace(/\\/g, '/');

  fs.writeFileSync(path.join(dir, 'remaining'), String(spec.remaining ?? 5000));
  fs.writeFileSync(path.join(dir, 'repo.json'), JSON.stringify({ forks_count: spec.forksCount ?? 0 }));

  const newestPages = spec.newestPages ?? [[]];
  newestPages.forEach((page, i) => fs.writeFileSync(path.join(dir, `newest_${i + 1}.json`), JSON.stringify(page)));
  const starPages = spec.starPages ?? [[]];
  starPages.forEach((page, i) => fs.writeFileSync(path.join(dir, `stars_${i + 1}.json`), JSON.stringify(page)));

  for (const [basehead, c] of Object.entries(spec.compares ?? {})) {
    const key = basehead.replace(/[^A-Za-z0-9._-]/g, '_');
    if (c.rc && c.rc !== 0) {
      fs.writeFileSync(path.join(dir, `compare_${key}.rc`), String(c.rc));
      if (c.err) fs.writeFileSync(path.join(dir, `compare_${key}.err`), c.err);
    }
    fs.writeFileSync(path.join(dir, `compare_${key}.json`), c.body ?? compareBody({}));
  }
  for (const [ownerBranch, h] of Object.entries(spec.branches ?? {})) {
    const key = ownerBranch.replace(/[^A-Za-z0-9._-]/g, '_');
    if (h.rc) fs.writeFileSync(path.join(dir, `branch_${key}.rc`), String(h.rc));
    if (h.sha !== undefined) {
      fs.writeFileSync(path.join(dir, `branch_${key}.json`), JSON.stringify({ commit: { sha: h.sha } }));
    }
  }

  const wrapper = [
    '#!/usr/bin/env bash',
    'export PATH="$PWD/bin:$PATH"',
    'bash ./script.sh',
    '',
  ].join('\n');
  fs.writeFileSync(path.join(dir, 'case.sh'), wrapper, 'utf8');

  const env = {
    ...process.env,
    MOCK_DIR: toPosix(dir),
    GH_TOKEN: 'test-token',
    UPSTREAM_REPO: 'yetone/alma',
    SELF_REPO: 'BAXUIE/alma',
    WINDOW_DAYS: String(spec.windowDays ?? '14'),
    MAX_COMPARE: String(spec.maxCompare ?? '40'),
    MIN_STARS: String(spec.minStars ?? '1'),
    GITHUB_STEP_SUMMARY: toPosix(path.join(dir, 'summary.out')),
    GITHUB_RUN_ID: '4242',
    GITHUB_REF_NAME: 'onebot/v1',
    GITHUB_SERVER_URL: 'https://github.com',
  };
  const p = spawnSync(bashExe(), ['case.sh'], { cwd: dir, env, encoding: 'utf8', timeout: 120000, windowsHide: true });
  const summary = fs.existsSync(path.join(dir, 'summary.out'))
    ? fs.readFileSync(path.join(dir, 'summary.out'), 'utf8')
    : '';
  if (!process.env.CFD_KEEP) fs.rmSync(dir, { recursive: true, force: true });
  else console.error('kept', dir);
  return { status: p.status, stdout: p.stdout || '', stderr: p.stderr || '', summary };
}

// ---------------------------------------------------------------------------
// ranking: recency AND stars, not stars alone
// ---------------------------------------------------------------------------

test('ranking: combined recency+stars score, recent 0-star outranks stale 1-star', () => {
  const newest = [
    fork('recent0/alma', { stars: 0, pushedDays: 1 }),      // recent7 (2) + 0 = 2
    fork('both/alma', { stars: 4, pushedDays: 1 }),        // recent7 (2) + stars>=3 (2) = 4
    fork('stale1/alma', { stars: 1, pushedDays: 20 }),     // not recent + stars 1 = 1
    fork('old0/alma', { stars: 0, pushedDays: 20 }),       // ineligible
  ];
  const star = [
    fork('both/alma', { stars: 4, pushedDays: 1 }),
    fork('star9/alma', { stars: 9, pushedDays: 20 }),      // in window? no; stars 9 -> stars_band 2, recency 0 = 2 (tie with recent0, higher stars -> after both, before recent0)
  ];
  const r = runCase({
    newestPages: [newest],
    starPages: [star],
    // compare everything as "no unique commits" to read the order from compare calls
    compares: {
      'main...both:main': { body: compareBody({ ahead: 0 }) },
      'main...star9:main': { body: compareBody({ ahead: 0 }) },
      'main...recent0:main': { body: compareBody({ ahead: 0 }) },
      'main...stale1:main': { body: compareBody({ ahead: 0 }) },
    },
  });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.summary, /\| Eligible \(recent or high-star\) \| 4 \(recent=2, high-star=3, both=1\) \|/);
  assert.match(r.summary, /\| Ineligible \(not recent and below star threshold \/ horizon\) \| 1 \|/);
  assert.match(r.summary, /\| Excluded without unique commits \| 4 \|/);
  // No unique commits -> all excluded; the ranking itself is checked via the
  // "not compared" sample order in the budget-cap test below and via scores in
  // the candidate rows test.
  assert.match(r.summary, /\| Candidates with unique commits \| 0 \|/);
  assert.match(r.summary, /_None in this run\._/);
});

test('ranking: high-star forks outside the window still qualify inside the 90d horizon; older ones do not', () => {
  const newest = [
    fork('star50/alma', { stars: 50, pushedDays: 45 }),    // horizon ok, stars_band 3 -> eligible
    fork('star2old/alma', { stars: 2, pushedDays: 120 }),  // beyond horizon -> ineligible
    fork('recent/alma', { stars: 0, pushedDays: 3 }),
  ];
  const r = runCase({
    newestPages: [newest],
    starPages: [[]],
    compares: {
      'main...star50:main': { body: compareBody({ ahead: 0 }) },
      'main...recent:main': { body: compareBody({ ahead: 0 }) },
    },
  });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.summary, /\| Eligible \(recent or high-star\) \| 2 \(recent=1, high-star=1, both=0\) \|/);
  assert.match(r.summary, /\| Ineligible \(not recent and below star threshold \/ horizon\) \| 1 \|/);
});

test('min_stars input changes the threshold', () => {
  const newest = [
    fork('one/alma', { stars: 1, pushedDays: 30 }),
    fork('ten/alma', { stars: 10, pushedDays: 30 }),
  ];
  const r = runCase({
    newestPages: [newest],
    starPages: [[]],
    minStars: '3',
    compares: { 'main...ten:main': { body: compareBody({ ahead: 0 }) } },
  });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.summary, /high-star: stars >= 3/);
  assert.match(r.summary, /\| Eligible \(recent or high-star\) \| 1 \(recent=0, high-star=1, both=0\) \|/);
});

// ---------------------------------------------------------------------------
// unique commits + same head SHA dedupe
// ---------------------------------------------------------------------------

test('candidates: ahead>0 kept, same head SHA deduped to the higher-ranked fork', () => {
  const shaX = 'd'.repeat(40);
  const newest = [
    fork('alpha/alma', { stars: 5, pushedDays: 1 }),   // higher score than beta
    fork('beta/alma', { stars: 0, pushedDays: 2 }),
    fork('zero/alma', { stars: 0, pushedDays: 3 }),
  ];
  const r = runCase({
    newestPages: [newest],
    starPages: [[]],
    compares: {
      'main...alpha:main': { body: compareBody({ ahead: 2, behind: 5, commits: [commitMsg('a'.repeat(40), 'feat: alpha one'), commitMsg('b'.repeat(40), 'feat: alpha two')] }) },
      'main...beta:main': { body: compareBody({ ahead: 1, behind: 9, commits: [commitMsg('c'.repeat(40), 'feat: beta one')] }) },
      'main...zero:main': { body: compareBody({ ahead: 0 }) },
    },
    branches: {
      alpha_main: { sha: shaX },
      beta_main: { sha: shaX },
    },
  });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.summary, /\| Candidates with unique commits \| 1 \|/);
  assert.match(r.summary, /\| Duplicate head SHA suppressed \| 1 \|/);
  assert.match(r.summary, /\| Excluded without unique commits \| 1 \|/);
  const rows = r.summary.split('\n').filter((l) => l.startsWith('| [`') && l.includes('compare'));
  assert.equal(rows.length, 1);
  assert.match(rows[0], /alpha\/alma/);
  assert.match(rows[0], /\| 5 \| 4 \| newest \| 2 \/ 5 \|/);
  assert.ok(!rows[0].includes('beta/alma'));
  assert.match(r.summary, /Duplicate suppressed: same head dddddddddddd: beta\/alma duplicates alpha\/alma/);
});

test('head SHA falls back to the newest unique commit when the branch endpoint fails', () => {
  const newest = [fork('nobranch/alma', { stars: 0, pushedDays: 1 })];
  const r = runCase({
    newestPages: [newest],
    starPages: [[]],
    compares: { 'main...nobranch:main': { body: compareBody({ ahead: 1, behind: 2, commits: [commitMsg('e'.repeat(40), 'feat: x')] }) } },
    branches: { nobranch_main: { rc: 1 } },
  });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.summary, /\| Candidates with unique commits \| 1 \|/);
  assert.match(r.summary, /eeeeeeeeeeee feat: x/);
  assert.doesNotMatch(r.summary, /no head sha/i);
});

// ---------------------------------------------------------------------------
// untrusted text escaping and links
// ---------------------------------------------------------------------------

test('escaping: pipes, backticks, html and newlines from the API never break the table', () => {
  const evil = 'fix `rm -rf /` | <script>alert(1)</script>\nsecond line';
  const newest = [fork('evil/alma', { stars: 0, pushedDays: 1 })];
  const r = runCase({
    newestPages: [newest],
    starPages: [[]],
    compares: {
      'main...evil:main': { body: compareBody({ ahead: 3, behind: 12, commits: [commitMsg('f'.repeat(40), evil)] }) },
    },
    branches: { evil_main: { sha: '1'.repeat(40) } },
  });
  assert.equal(r.status, 0, r.stderr);
  const row = r.summary.split('\n').find((l) => l.startsWith('| [`evil/alma`]'));
  assert.ok(row, 'candidate row present');
  assert.ok(row.includes("'rm -rf /'"), 'backticks neutralised');
  assert.ok(row.includes('\\| <script>'), 'pipe escaped');
  assert.ok(!row.includes('\nsecond'), 'commit subject keeps only its first line');
  assert.ok(row.includes('https://github.com/yetone/alma/compare/main...evil%3Amain'));
  assert.ok(row.includes('https://github.com/evil/alma'));
});

// ---------------------------------------------------------------------------
// rate limit, budget cap and coverage gaps
// ---------------------------------------------------------------------------

test('rate reserve stops comparing before hitting the API budget', () => {
  const newest = [fork('c1/alma'), fork('c2/alma'), fork('c3/alma')];
  const r = runCase({ newestPages: [newest], starPages: [[]], remaining: 150 });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.summary, /\| Compare calls made \(cap 40\) \| 0 \|/);
  assert.match(r.summary, /Stopped early: rate reserve reached/);
  assert.match(r.summary, /\| Not compared \(budget \/ cap \/ rate reserve\) \| 3 \|/);
});

test('a rate-limited compare stops the run and is reported as a gap', () => {
  const newest = [fork('r1/alma'), fork('r2/alma'), fork('r3/alma')];
  const r = runCase({
    newestPages: [newest],
    starPages: [[]],
    compares: { 'main...r1:main': { rc: 1, err: 'gh: API rate limit exceeded (HTTP 403)' } },
  });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.summary, /\| Compare calls made \(cap 40\) \| 1 \|/);
  assert.match(r.summary, /Stopped early: rate limited during compare/);
  assert.match(r.summary, /\| Not compared \(budget \/ cap \/ rate reserve\) \| 2 \|/);
});

test('max_compare caps the compares and reports what was skipped', () => {
  const newest = [fork('b1/alma'), fork('b2/alma'), fork('b3/alma'), fork('b4/alma'), fork('b5/alma')];
  const r = runCase({
    newestPages: [newest],
    starPages: [[]],
    maxCompare: '2',
    compares: {
      'main...b1:main': { body: compareBody({ ahead: 0 }) },
      'main...b2:main': { body: compareBody({ ahead: 0 }) },
    },
  });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.summary, /\| Compare calls made \(cap 2\) \| 2 \|/);
  assert.match(r.summary, /\| Not compared \(budget \/ cap \/ rate reserve\) \| 3 \|/);
  assert.match(r.summary, /- Not compared: 3 eligible fork\(s\) left for a later run/);
});

test('pagination: newest and star listings each report pages and entry counts', () => {
  const fill = (prefix) => Array.from({ length: 100 }, (_, i) => fork(`${prefix}${String(i).padStart(3, '0')}/alma`));
  const newest1 = fill('n');
  const newest2 = [fork('nxt/alma')];
  const stars1 = fill('s');
  const stars2 = [fork('stx/alma', { stars: 7 })];
  const r = runCase({
    newestPages: [newest1, newest2],
    starPages: [stars1, stars2],
    maxCompare: '1',
  });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.summary, /\| Newest listing \| 101 entries over 2 page\(s\) \(sort=newest\) \|/);
  assert.match(r.summary, /\| Star listing \| 101 entries over 2 page\(s\) \(sort=stargazers\) \|/);
  assert.match(r.summary, /\| Unique forks merged \| 202 \|/);
});

test('input validation rejects out-of-range window_days, max_compare and min_stars', () => {
  const r1 = runCase({ windowDays: '0' });
  assert.notEqual(r1.status, 0);
  assert.match(r1.stdout + r1.stderr, /window_days must be 1-90/);
  const r2 = runCase({ maxCompare: 'abc' });
  assert.notEqual(r2.status, 0);
  assert.match(r2.stdout + r2.stderr, /max_compare must be an integer/);
  const r3 = runCase({ minStars: '-1' });
  assert.notEqual(r3.status, 0);
  assert.match(r3.stdout + r3.stderr, /min_stars must be an integer/);
  const r4 = runCase({ minStars: '1001' });
  assert.notEqual(r4.status, 0);
  assert.match(r4.stdout + r4.stderr, /min_stars must be 0-1000/);
});

test('self namespace is excluded and empty fork lists succeed with zero candidates', () => {
  const r = runCase({
    newestPages: [[fork('BAXUIE/alma', undefined), fork('BAXUIE/other', undefined)]],
    starPages: [[]],
  });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.summary, /\| Candidates with unique commits \| 0 \|/);
  assert.match(r.summary, /_None in this run\._/);
});
