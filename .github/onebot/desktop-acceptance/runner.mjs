#!/usr/bin/env node
// Desktop-side acceptance runner for the OneBot fork's native updater.
//
// What it does (each step is read-only against the repository and the
// checked-out tree; the only writes are the throwaway tree dir and the
// optional --json report file):
//
//   1. materializes the onebot tree from the committed patch series with
//      .github/onebot/release.mjs verify-series (the same tree the release
//      workflow builds), unless --reuse-tree names an existing tree;
//   2. copies the acceptance overlay (_test.go files in ./overlay) into
//      that tree — the overlay is NOT part of the patch series;
//   3. runs `go test` on Windows (or any OS with a Go toolchain):
//        - the existing TestFork* regressions in internal/nupdate
//        - the acceptance tests in internal/nupdate (TestDesktopAccept*)
//        - the acceptance tests in internal/app (TestDesktopAccept*)
//        - the existing About-page button / refused-config regressions in internal/app
//   4. optionally (--live) reads the published latest.yml feed (a ~500 byte
//      file) and reports whether it is a signed alma-native-onebot feed
//      newer than 0.4.3124-onebot.6 — no artifact is downloaded;
//   5. writes the JSON report (--json <file>, atomically) and prints a short
//      human summary. Exit code 0 = every gate green, 1 = something failed.
//
// Callable from a GitHub Windows runner step, e.g. (workflow changes are
// #70's to make):
//
//   node .github/onebot/desktop-acceptance/runner.mjs --repo . --json desktop-acceptance.json --live
//
// The acceptance tests simulate the machine on 0.4.3124-onebot.6 with
// locally generated keys and a local signed feed (httptest / 127.0.0.1):
// they are not a real-machine install and must not be reported as one.

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const SCHEMA = 'alma-desktop-acceptance/1';
export const INSTALLED_VERSION = '0.4.3124-onebot.6';
export const LIVE_FEED_URL = 'https://github.com/BAXUIE/alma/releases/latest/download/latest.yml';
export const FORK_PRODUCT = 'alma-native-onebot';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const OVERLAY_DIR = path.join(HERE, 'overlay');

/** The go test gates this runner runs, in order. */
export const GATES = [
  {
    id: 'nupdate-fork',
    package: './internal/nupdate/',
    run: '^TestFork',
    minTests: 11,
    what: 'existing fork feed / signature / differential rules (TestFork*)',
  },
  {
    id: 'nupdate-accept',
    package: './internal/nupdate/',
    run: '^TestDesktopAccept',
    minTests: 3,
    what: 'acceptance: 3124 -> newer signed feed discovery + signature + download, refuse official/tampered/downgrade, quit gate',
  },
  {
    id: 'app-accept',
    package: './internal/app/',
    run: '^TestDesktopAccept',
    minTests: 3,
    what: 'acceptance: About check from 3124 through pkgCheck, fork feed guard, OneBot never arms auto install',
  },
  {
    id: 'app-button',
    package: './internal/app/',
    run: '^(TestOneBotOriginalButton|TestPkgCheckReportsRefusedFeedConfig|TestPkgRelaunchRefusesRefusedFeedConfig)$',
    minTests: 3,
    what: 'existing native Check-for-updates button and refused-config regressions',
  },
];

export function parseArgs(argv) {
  const out = { _: [] };
  const values = new Set(['repo', 'tree-dir', 'go', 'json', 'only']);
  const booleans = new Set(['live', 'reuse-tree', 'keep-tree', 'help']);
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (!a.startsWith('--')) {
      out._.push(a);
      continue;
    }
    const key = a.slice(2);
    if (booleans.has(key)) {
      out[key] = true;
      continue;
    }
    if (!values.has(key)) throw new Error(`unknown option --${key}`);
    const next = argv[i + 1];
    if (next === undefined || next.startsWith('--')) throw new Error(`--${key} needs a value`);
    out[key] = next;
    i += 1;
  }
  return out;
}

/**
 * Parse `go test -v` output.
 * Top-level test names (no leading whitespace) go to passed/failed/skipped;
 * indented subtests are only counted.
 */
export function parseGoTestOutput(stdout) {
  const res = { passed: [], failed: [], skipped: [], subtests: { pass: 0, fail: 0, skip: 0 } };
  for (const line of String(stdout).split(/\r?\n/)) {
    const top = /^--- (PASS|FAIL|SKIP): (\S+) \(/.exec(line);
    if (top) {
      if (top[1] === 'PASS') res.passed.push(top[2]);
      else if (top[1] === 'FAIL') res.failed.push(top[2]);
      else res.skipped.push(top[2]);
      continue;
    }
    const sub = /^\s+--- (PASS|FAIL|SKIP): (\S+) \(/.exec(line);
    if (sub) {
      if (sub[1] === 'PASS') res.subtests.pass += 1;
      else if (sub[1] === 'FAIL') res.subtests.fail += 1;
      else res.subtests.skip += 1;
    }
  }
  return res;
}

/** A gate is green when the test process exited 0, nothing failed and at least `min` listed tests passed. */
export function evaluateGate(def, exitCode, stdout, stderr) {
  const parsed = parseGoTestOutput(stdout);
  const failedRun = parsed.failed.length > 0 || parsed.subtests.fail > 0;
  const ok = exitCode === 0 && !failedRun && parsed.passed.length >= def.minTests;
  return {
    id: def.id,
    ok,
    package: def.package,
    run: def.run,
    what: def.what,
    minTests: def.minTests,
    exitCode,
    listed: parsed.passed,
    failed: parsed.failed,
    skipped: parsed.skipped,
    subtests: parsed.subtests,
    okTests: parsed.passed.length,
    stderrTail: ok ? '' : tail(stderr || stdout, 800),
  };
}

function tail(text, n) {
  const s = String(text ?? '').trimEnd();
  return s.length <= n ? s : `…${s.slice(s.length - n)}`;
}

/** Numeric-ish sort key of an Alma version: 0.4.3154-onebot.6 -> [0,4,3154,6]. */
export function versionParts(v) {
  const m = /^(\d+)\.(\d+)\.(\d+)(?:-onebot\.(\d+))?/.exec(String(v ?? '').trim());
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] === undefined ? null : Number(m[4])];
}

/** -1, 0 or 1 comparing two Alma versions; null when either is not a version. */
export function compareVersions(a, b) {
  const pa = versionParts(a);
  const pb = versionParts(b);
  if (!pa || !pb) return null;
  for (let i = 0; i < 4; i += 1) {
    const x = pa[i];
    const y = pb[i];
    if (x === y) continue;
    if (x === null) return -1;
    if (y === null) return 1;
    return x < y ? -1 : 1;
  }
  return 0;
}

/** Parse the electron-builder style latest.yml (text, not YAML-parsed). */
export function parseLatestFeed(text) {
  const s = String(text ?? '');
  const pick = (re) => {
    const m = re.exec(s);
    return m ? m[1].trim() : '';
  };
  const version = pick(/^version:\s*(.+)$/m);
  const product = pick(/^product:\s*(.+)$/m);
  const fileUrl = pick(/^\s*-\s*url:\s*(.+)$/m) || pick(/^path:\s*(.+)$/m);
  const hasSignature = /^\s*signature:\s*\S/m.test(s);
  const hasSha512 = /^\s*sha512:\s*\S/m.test(s);
  return { version, product, fileUrl, hasSignature, hasSha512 };
}

export function evaluateLive(text, status, treeVersion) {
  const f = parseLatestFeed(text);
  const isFork = f.product === FORK_PRODUCT;
  const newer = compareVersions(f.version, INSTALLED_VERSION);
  const vsTree = treeVersion ? compareVersions(f.version, treeVersion) : null;
  return {
    url: LIVE_FEED_URL,
    httpStatus: status,
    version: f.version,
    product: f.product,
    fileUrl: f.fileUrl,
    hasSignature: f.hasSignature,
    hasSha512: f.hasSha512,
    isOneBotChannelRelease: /^\d+\.\d+\.\d+-onebot\.\d+$/.test(f.version),
    isForkFeed: isFork,
    newerThanInstalled3124: newer !== null && newer > 0,
    equalsTreeVersion: vsTree === 0,
    ok: status === 200 && isFork && f.hasSignature && newer !== null && newer > 0,
  };
}

function overlayFiles() {
  const out = [];
  const walk = (dir, rel) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) walk(p, r);
      else out.push({ from: p, rel: r });
    }
  };
  walk(OVERLAY_DIR, '');
  return out.sort((a, b) => a.rel.localeCompare(b.rel));
}

function run(cmd, args, opts = {}) {
  const res = spawnSync(cmd, args, {
    encoding: 'utf8',
    windowsHide: true,
    maxBuffer: 64 * 1024 * 1024,
    ...opts,
  });
  return {
    status: res.status === null ? 1 : res.status,
    stdout: res.stdout ?? '',
    stderr: res.stderr ?? '',
    error: res.error ? String(res.error.message ?? res.error) : '',
  };
}

function materializeSeries(repo, treeDir) {
  const release = path.join(repo, '.github', 'onebot', 'release.mjs');
  if (!fs.existsSync(release)) throw new Error(`no release.mjs under ${repo}`);
  const r = run(process.execPath, [
    release,
    'verify-series',
    '--repo', repo,
    '--manifest', path.join(repo, '.github', 'onebot', 'series-manifest.json'),
    '--patches-dir', path.join(repo, '.github', 'onebot', 'patches'),
    '--tree-dir', treeDir,
  ]);
  if (r.status !== 0) {
    throw new Error(`verify-series failed (exit ${r.status}):\n${tail(r.stderr || r.stdout, 1200)}`);
  }
  return r;
}

function treeInfo(treeDir) {
  const marker = path.join(treeDir, '.onebot-tree');
  const sha = fs.existsSync(marker) ? fs.readFileSync(marker, 'utf8').trim() : '';
  const pkgFile = path.join(treeDir, 'package.json');
  const pkg = fs.existsSync(pkgFile) ? JSON.parse(fs.readFileSync(pkgFile, 'utf8')) : {};
  return { dir: treeDir, sha, version: pkg.version ?? '' };
}

function applyOverlay(treeDir) {
  const applied = [];
  for (const f of overlayFiles()) {
    const to = path.join(treeDir, ...f.rel.split('/'));
    fs.mkdirSync(path.dirname(to), { recursive: true });
    fs.copyFileSync(f.from, to);
    applied.push(f.rel);
  }
  return applied;
}

async function liveProbe() {
  try {
    const res = await fetch(LIVE_FEED_URL, {
      redirect: 'follow',
      headers: { 'User-Agent': 'alma-desktop-acceptance' },
      signal: AbortSignal.timeout(20000),
    });
    const text = await res.text();
    return { ...evaluateLive(text, res.status, ''), error: '' };
  } catch (err) {
    return { url: LIVE_FEED_URL, ok: false, error: String(err?.message ?? err) };
  }
}

function writeJsonAtomic(file, data) {
  const abs = path.resolve(file);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  const tmp = `${abs}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, `${JSON.stringify(data, null, 2)}\n`, 'utf8');
  fs.renameSync(tmp, abs);
}

function usage() {
  return `usage: node .github/onebot/desktop-acceptance/runner.mjs [options]
  --repo <dir>        fork repository root (default: cwd)
  --tree-dir <dir>    where verify-series materializes the tree (default: OS temp dir)
  --reuse-tree        reuse --tree-dir if it already holds a .onebot-tree marker
  --keep-tree         keep the materialized tree (default: kept only with --tree-dir)
  --go <path>         go executable (default: go from PATH)
  --only <ids>        comma list of gate ids and/or "live" (default: all)
  --live              also read the published latest.yml (read-only, ~500 bytes)
  --json <file>       write the JSON report to this file (atomic)
  --help
`;
}

export async function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    process.stderr.write(`${err.message}\n${usage()}`);
    return 2;
  }
  if (opts.help) {
    process.stdout.write(usage());
    return 0;
  }
  const repo = path.resolve(opts.repo ?? process.cwd());
  const tempTree = !opts['tree-dir'];
  const treeDir = path.resolve(
    opts['tree-dir'] ?? path.join(os.tmpdir(), `alma-desktop-acceptance-${process.pid}`),
  );
  const go = opts.go ?? 'go';
  const only = opts.only ? new Set(opts.only.split(',').map((s) => s.trim()).filter(Boolean)) : null;
  const startedAt = new Date().toISOString();

  const report = {
    schema: SCHEMA,
    ok: false,
    startedAt,
    finishedAt: '',
    repo,
    tree: null,
    series: { materialized: false, ok: false },
    overlay: [],
    gates: [],
    live: null,
    error: '',
  };

  try {
    if (!(opts['reuse-tree'] && fs.existsSync(path.join(treeDir, '.onebot-tree')))) {
      materializeSeries(repo, treeDir);
      report.series.materialized = true;
    }
    report.series.ok = true;
    report.tree = treeInfo(treeDir);
    if (!report.tree.version) throw new Error(`no package.json version in tree ${treeDir}`);
    report.overlay = applyOverlay(treeDir);

    const cwd = path.join(treeDir, 'desktop-native');
    for (const def of GATES) {
      if (only && !only.has(def.id)) continue;
      const r = run(go, ['test', def.package, '-count=1', '-v', '-run', def.run], { cwd });
      const gate = evaluateGate(def, r.status, r.stdout, r.stderr || r.error);
      report.gates.push(gate);
      process.stdout.write(
        `[${gate.ok ? 'PASS' : 'FAIL'}] ${def.id}: ${gate.okTests}/${def.minTests} tests ` +
          `(exit ${gate.exitCode}) — ${def.what}\n`,
      );
    }

    if (opts.live || (only && only.has('live'))) {
      const live = await liveProbe();
      if (live && report.tree?.version) {
        live.equalsTreeVersion = compareVersions(live.version, report.tree.version) === 0;
      }
      report.live = live;
      process.stdout.write(
        `[${live.ok ? 'PASS' : 'FAIL'}] live feed: version=${live.version || '?'} product=${live.product || '?'} ` +
          `newerThan3124=${live.newerThanInstalled3124}\n`,
      );
    }

    const gatesOk = report.gates.every((g) => g.ok);
    const liveOk = report.live ? report.live.ok : true;
    report.ok = report.series.ok && gatesOk && liveOk;
  } catch (err) {
    report.error = String(err?.message ?? err);
    process.stdout.write(`[FAIL] ${report.error}\n`);
  }

  report.finishedAt = new Date().toISOString();
  if (opts.json) writeJsonAtomic(opts.json, report);
  if (tempTree && !opts['keep-tree']) fs.rmSync(treeDir, { recursive: true, force: true });

  process.stdout.write(`desktop-acceptance: ${report.ok ? 'OK' : 'FAILED'}\n`);
  return report.ok ? 0 : 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().then((code) => {
    process.exitCode = code;
  });
}
