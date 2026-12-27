#!/usr/bin/env node
/**
 * .github/onebot/release.mjs — guards for the OneBot fork's manual candidate
 * workflow (.github/workflows/onebot-release.yml).
 *
 * Subcommands
 *   verify-series   补丁源校验: apply the committed OneBot patch series
 *                   (.github/onebot/patches/NNNN-*.patch) to the selected
 *                   official baseline in a throwaway index. Every patch file
 *                   has to carry the `git patch-id --stable` the manifest pins
 *                   and be the blob committed in HEAD; the version patch is
 *                   synthesized from the baseline's own version, every other
 *                   patch applies unchanged (no --3way, no fuzz), and the
 *                   resulting tree has to equal the pinned one.
 *   verify-anchors  Static half of the OneBot compatibility gate
 *                   (.github/onebot/compat-anchors.json).
 *   assert-gotest   Assert every named gate test reported PASS in a
 *                   `go test -v` log (a test that does not exist also exits 0,
 *                   so the log has to be read, not just the exit code).
 *   stage           Collect the built candidate, write BUILD-MANIFEST.json and
 *                   SHA256SUMS.txt. This is the artifact boundary: a candidate
 *                   bundle, never an installer, never an install.
 *   package-windows Build the release assets of a Windows x64 candidate: the
 *                   zip the native updater swaps in (alma-<version>-win-x64.zip,
 *                   one top-level Alma/ directory, Alma.exe inside) and the
 *                   generic feed that advertises it (latest.yml with version,
 *                   product, files[url/sha512/size], path, sha512, releaseDate).
 *   verify-feed     Re-read a release folder the way the native updater does
 *                   (internal/nupdate: ParseFeed, PickFile, soleEntry, verifyApp)
 *                   and re-hash the zip: every advertised file must exist with
 *                   the feed's size and sha512, the feed must be a native one,
 *                   and the zip must be the shape the updater unpacks.
 *
 * Every subcommand exits non-zero on any problem, so a failing step stops the
 * job before anything is uploaded or released.
 *
 * No network access other than one `git fetch` of the pinned official tag into
 * the throwaway CI checkout.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';

const USAGE = `usage: node release.mjs <subcommand> [options]

subcommands
  verify-series   --manifest <file> --patches-dir <dir> [--repo <dir>]
                  [--upstream-commit <sha>] [--upstream-tag <tag>]
                  [--upstream-url <url>] [--tree-dir <dir>]
                  [--assert-tree <sha>] [--assert-commit <sha>]
                  [--github-output <file>]
  verify-anchors  --anchors <file> [--repo <dir>] [--github-output <file>]
  assert-gotest   --log <file> --anchors <file>
  stage           --out <dir> --version <v> --commit <sha> --tree <sha>
                  [--upstream-tag <tag>] [--upstream-commit <sha>]
                  [--gate <text>] [--anchors <file>] [--repo <dir>]
  package-windows --version <v> [--from <candidate dir>] [--out <release dir>]
                  [--channel latest] [--release-notes <file>] [--github-output <file>]
  verify-feed     [--dir <release dir>] [--feed <name>] [--version <v>]
                  [--feed-url <url>] [--public-key <b64>] [--unsigned-ok]
                  [--github-output <file>]
  sign-feed       --dir <dir> [--feed <name>] --key-env <ENV> --public-key <b64>
                  [--github-output <file>]
  verify-stable   --releases <file> --version <v> [--tag <tag>]
                  [--github-output <file>]
  refuse-published --releases <file> --tag <tag> [--version <v>]

common options
  --repo <dir>    repository root (default: .)
  --json          print the result object as JSON
`;

// --------------------------------------------------------------------------
// CLI plumbing
// --------------------------------------------------------------------------
const BOOLEAN_FLAGS = new Set(['json', 'help']);

/**
 * Parse argv. With a `spec` ({ values: [...] }) the option set is closed: an
 * unknown flag or a value flag with no value fails instead of being silently
 * read as a boolean, so a typo can never turn "verify the new baseline" into
 * "verify nothing and pass".
 */
function parseArgs(argv, spec = null) {
  const out = { _: [] };
  const values = new Set(spec?.values ?? []);
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (!a.startsWith('--')) {
      out._.push(a);
      continue;
    }
    const key = a.slice(2);
    if (BOOLEAN_FLAGS.has(key)) {
      out[key] = true;
      continue;
    }
    const next = argv[i + 1];
    if (spec) {
      if (!values.has(key)) {
        fail(
          `unknown option --${key}\n  accepted: ${[...values].map((v) => `--${v}`).join(' ')} ` +
            '(--json, --help)',
        );
      }
      if (next === undefined || next.startsWith('--')) fail(`--${key} needs a value`);
      out[key] = next;
      i += 1;
      continue;
    }
    if (next === undefined || next.startsWith('--')) {
      out[key] = true;
      continue;
    }
    out[key] = next;
    i += 1;
  }
  return out;
}

function fail(message) {
  const err = new Error(message);
  err.expected = true;
  throw err;
}

function log(message) {
  process.stdout.write(`${message}\n`);
}

function group(title) {
  log('');
  log(`== ${title} ==`);
}

function ok(message) {
  log(`  [PASS] ${message}`);
}

function note(message) {
  log(`  [note] ${message}`);
}

/** Append key=value pairs to $GITHUB_OUTPUT (a no-op when not in Actions). */
function writeOutputs(file, pairs) {
  if (!file || file === true) return;
  const lines = [];
  for (const [k, v] of Object.entries(pairs)) {
    const value = String(v ?? '');
    if (value.includes('\n')) {
      lines.push(`${k}<<__EOF__`, value, '__EOF__');
    } else {
      lines.push(`${k}=${value}`);
    }
  }
  fs.appendFileSync(file, `${lines.join('\n')}\n`, 'utf8');
}

// --------------------------------------------------------------------------
// child_process helpers
// --------------------------------------------------------------------------
function run(cmd, args, opts = {}) {
  try {
    const stdout = execFileSync(cmd, args, {
      cwd: opts.cwd,
      input: opts.input,
      encoding: 'utf8',
      maxBuffer: 1 << 28,
      env: {
        ...process.env,
        GIT_TERMINAL_PROMPT: '0',
        GIT_ASKPASS: '',
        GIT_PAGER: 'cat',
        PAGER: 'cat',
        ...(opts.env ?? {}),
      },
    });
    return { code: 0, stdout: String(stdout ?? ''), stderr: '' };
  } catch (err) {
    return {
      code: typeof err.status === 'number' ? err.status : 1,
      stdout: String(err.stdout ?? ''),
      stderr: String(err.stderr ?? err.message ?? err),
    };
  }
}

function gitIn(repo, args, opts = {}) {
  return run('git', ['-C', repo, ...args], opts);
}

function gitOut(repo, args, opts = {}) {
  const r = gitIn(repo, args, opts);
  if (r.code !== 0) {
    fail(`git ${args.join(' ')} failed (exit ${r.code})\n${r.stderr.trim()}`);
  }
  return r.stdout.replace(/\r\n/g, '\n').trim();
}

function readJson(file) {
  let raw;
  try {
    raw = fs.readFileSync(file, 'utf8');
  } catch (err) {
    fail(`cannot read ${file}: ${err.message}`);
  }
  try {
    return JSON.parse(raw);
  } catch (err) {
    fail(`${file} is not valid JSON: ${err.message}`);
  }
}

// --------------------------------------------------------------------------
// verify-series — 补丁源校验
// --------------------------------------------------------------------------
function ensureUpstreamCommit(repo, { commit, tag, url }) {
  if (gitIn(repo, ['cat-file', '-e', `${commit}^{commit}`]).code === 0) {
    return 'already local';
  }
  if (!url || !tag) {
    fail(
      `upstream commit ${commit} is not in this checkout, and no --upstream-url/--upstream-tag ` +
        'were given to fetch it',
    );
  }
  note(`upstream commit ${commit.slice(0, 12)} not present locally; fetching ${tag} into this checkout`);
  const fetched = gitIn(repo, ['fetch', '--no-tags', '--quiet', url, `refs/tags/${tag}:refs/tags/${tag}`]);
  if (fetched.code !== 0) {
    fail(`git fetch ${tag} from ${url} failed (exit ${fetched.code})\n${fetched.stderr.trim()}`);
  }
  const got = gitOut(repo, ['rev-parse', `${tag}^{commit}`]);
  if (got !== commit) {
    fail(
      `upstream tag ${tag} moved between the read-only probe and the fetch:\n` +
        `  probe: ${commit}\n  fetch: ${got}\n` +
        'refusing to build a tag that moved',
    );
  }
  return `fetched ${tag}`;
}

// --------------------------------------------------------------------------
// verify-series — 补丁源校验
//
// The series is no longer carried as fork commits that have to be rebased onto
// every new official release. It is a set of committed patch files under
// .github/onebot/patches/, and verify-series
//   * pins each patch file to the reviewed diff (git patch-id --stable of the
//     file itself == the manifest's stablePatchId) and to the committed blob,
//   * applies the series to the selected official baseline in a throwaway
//     index and object directory: no ref, no branch and no working tree of the
//     repository is touched,
//   * synthesizes the one version patch (the patch that only rewrites
//     package.json's "version") from the baseline's own version plus the
//     manifest's suffix, so a new official version line stops conflicting;
//     every other patch must apply byte-for-byte — no --3way, no fuzz,
//   * pins the resulting tree (on the pinned baseline it must equal
//     manifest.finalTree) and, with --tree-dir, materializes it for the build.
// --------------------------------------------------------------------------
const SERIES_IDENTITY = { name: 'alma-onebot-ci', email: 'alma-onebot-ci@localhost' };

// Settings the series check must not inherit from whoever's git config is around.
const GIT_SAFE = [
  '-c',
  'core.autocrlf=false',
  '-c',
  'core.longpaths=true',
  '-c',
  'commit.gpgsign=false',
];

/** git, with the series check's own config (identity, line endings, long paths). */
function gitSafe(repo, args, opts = {}) {
  return gitIn(repo, [...GIT_SAFE, ...args], opts);
}

/** git output with LF endings and nothing trimmed: blob bytes must stay exact. */
function gitRaw(repo, args, opts = {}) {
  const r = gitSafe(repo, args, opts);
  if (r.code !== 0) fail(`git ${args.join(' ')} failed (exit ${r.code})\n${r.stderr.trim()}`);
  return r.stdout.replace(/\r\n/g, '\n');
}

/** `git patch-id --stable` of a patch file — the identity of the reviewed diff. */
function patchFileId(file) {
  const r = run('git', ['patch-id', '--stable'], { input: fs.readFileSync(file, 'utf8') });
  if (r.code !== 0) fail(`git patch-id failed for ${file}: ${r.stderr.trim()}`);
  const id = r.stdout.trim().split(/\s+/)[0] ?? '';
  if (!/^[0-9a-f]{40}$/.test(id)) fail(`${file}: git patch-id produced no id (an empty diff is not a patch)`);
  return id;
}

/** The paths a patch file names (`diff --git a/<p> b/<p>`). */
function patchPaths(text) {
  const out = new Set();
  for (const line of text.split('\n')) {
    const m = /^diff --git a\/(.+?) b\/(.+)$/.exec(line);
    if (m) out.add(m[2]);
  }
  return out;
}

/**
 * The patch that only rewrites package.json's "version" line, or null.
 *
 * That one line is the only thing in this series that a new official release
 * can break by construction, so it is the one patch that is synthesized from
 * the selected baseline. A patch touching anything else is never synthesized.
 */
function versionOnlyPatch(text) {
  const paths = [...patchPaths(text)];
  if (paths.length !== 1 || paths[0] !== 'package.json') return null;
  const minus = [];
  const plus = [];
  for (const line of text.split('\n')) {
    if (line.startsWith('---') || line.startsWith('+++')) continue;
    if (line.startsWith('-')) minus.push(line.slice(1));
    else if (line.startsWith('+')) plus.push(line.slice(1));
  }
  if (minus.length !== 1 || plus.length !== 1) return null;
  const re = /^\s*"version"\s*:\s*"([^"]+)"\s*,?\s*$/;
  const from = re.exec(minus[0]);
  const to = re.exec(plus[0]);
  if (!from || !to) return null;
  return { from: from[1], to: to[1] };
}

/** The fork suffix the manifest pins: 0.4.3067 + "-onebot.3" -> 0.4.3067-onebot.3. */
function versionSuffix(manifest) {
  const base = String(manifest.patchBaseVersion ?? '');
  const full = String(manifest.patchVersion ?? '');
  if (!base || !full.startsWith(base) || full === base) {
    fail(
      `the manifest pins patchVersion ${JSON.stringify(full)} on patchBaseVersion ${JSON.stringify(base)}; ` +
        'the suffix has to be a non-empty extension of the base version',
    );
  }
  return full.slice(base.length);
}

/** Relative paths resolve against --repo, so the check does not depend on cwd. */
function resolveIn(repo, p) {
  return path.isAbsolute(p) ? p : path.resolve(repo, p);
}

function listPatchFiles(dir) {
  let names;
  try {
    names = fs.readdirSync(dir);
  } catch (err) {
    fail(`cannot read the patch series directory ${dir}: ${err.message}`);
  }
  return names
    .filter((n) => n.endsWith('.patch'))
    .sort()
    .map((n) => path.join(dir, n));
}

function countFiles(dir) {
  let n = 0;
  for (const e of fs.readdirSync(dir, { recursive: true, withFileTypes: true })) {
    if (e.isFile()) n += 1;
  }
  return n;
}

function verifySeries(argv) {
  const o = parseArgs(argv, {
    values: [
      'repo',
      'manifest',
      'patches-dir',
      'upstream-commit',
      'upstream-tag',
      'upstream-url',
      'tree-dir',
      'assert-tree',
      'assert-commit',
      'github-output',
    ],
  });
  const repo = path.resolve(o.repo ?? '.');
  const manifestFile = resolveIn(repo, o.manifest ?? '.github/onebot/series-manifest.json');
  const patchesDir = resolveIn(repo, o['patches-dir'] ?? '.github/onebot/patches');
  const manifest = readJson(manifestFile);

  if (manifest.schema !== 'alma-onebot-series/1') {
    fail(`series manifest schema is ${JSON.stringify(manifest.schema)}, expected "alma-onebot-series/1"`);
  }
  const series = manifest.series ?? [];
  if (series.length !== manifest.seriesCount) {
    fail(`series manifest is inconsistent: seriesCount=${manifest.seriesCount} but ${series.length} entries`);
  }

  group(`补丁源校验 · patch series vs ${path.relative(process.cwd(), manifestFile) || manifestFile}`);

  if (gitSafe(repo, ['rev-parse', '--git-dir']).code !== 0) fail(`${repo} is not a git repository`);

  const head = gitOut(repo, ['rev-parse', '--verify', 'HEAD']);
  log(`  repository : ${repo}`);
  log(`  HEAD       : ${head}`);
  log(`  series     : ${patchesDir} (${series.length} patch file(s))`);
  log(`  pinned     : ${manifest.baseTag} = ${manifest.baseCommit} -> ${manifest.patchVersion}`);

  // ---- the patch files: committed, reviewed, in the pinned order --------
  const patchFiles = listPatchFiles(patchesDir);
  if (patchFiles.length !== series.length) {
    fail(
      `${patchesDir} holds ${patchFiles.length} .patch file(s) ` +
        `(${patchFiles.map((f) => path.basename(f)).join(', ') || 'none'}), the manifest pins ${series.length}.\n` +
        'The series is committed as .github/onebot/patches/NNNN-*.patch: a missing or extra patch has to be ' +
        'reviewed and .github/onebot/series-manifest.json updated in the same commit.',
    );
  }
  const patchTexts = [];
  for (let i = 0; i < series.length; i += 1) {
    const want = series[i];
    const file = patchFiles[i];
    const name = path.basename(file);
    const num = /^(\d{4})-/.exec(name);
    if (!num) fail(`${name}: patch files must be named NNNN-<slug>.patch so their order is pinned by name`);
    if (Number(num[1]) !== want.index) {
      fail(`${name} is patch ${Number(num[1])}, the manifest's entry ${i} is patch ${want.index}`);
    }
    const text = fs.readFileSync(file, 'utf8');
    if (!text.trim()) fail(`${name} is empty`);
    const id = patchFileId(file);
    if (id !== want.stablePatchId) {
      fail(
        `${name} has patch-id ${id}, the manifest pins ${want.stablePatchId}.\n` +
          'The committed patch file is not the diff that was reviewed. Regenerate the series and update ' +
          '.github/onebot/series-manifest.json in the same commit — never edit a patch in place.',
      );
    }
    const rel = path.relative(repo, file).split(path.sep).join('/');
    if (!rel.startsWith('..')) {
      const blob = gitSafe(repo, ['rev-parse', `HEAD:${rel}`]);
      if (blob.code !== 0) {
        fail(`${rel} is not committed in HEAD: the series has to live in the repository, not in a working directory`);
      }
      if (blob.stdout.trim() !== gitOut(repo, ['hash-object', '--', rel])) {
        fail(`${rel} differs from the blob committed in HEAD — a locally edited patch is not a reviewed patch`);
      }
    }
    patchTexts.push(text);
    ok(`patch ${want.index} ${name} patch-id ${id.slice(0, 12)}`);
  }

  // ---- the baseline ------------------------------------------------------
  const pinnedBase = manifest.baseCommit;
  const upstreamCommit = typeof o['upstream-commit'] === 'string' ? o['upstream-commit'] : pinnedBase;
  const upstreamTag = typeof o['upstream-tag'] === 'string' ? o['upstream-tag'] : manifest.baseTag;
  if (!/^[0-9a-f]{40}$/.test(upstreamCommit)) {
    fail(`--upstream-commit must be a 40-hex sha, got ${JSON.stringify(upstreamCommit)}`);
  }
  if (gitSafe(repo, ['cat-file', '-e', `${pinnedBase}^{commit}`]).code !== 0) {
    fail(
      `pinned base commit ${pinnedBase} (${manifest.baseTag}) is not in this repository. ` +
        'The fork must carry the official tag history its manifest names.',
    );
  }
  if (gitSafe(repo, ['cat-file', '-e', `${upstreamCommit}^{commit}`]).code !== 0) {
    const how = ensureUpstreamCommit(repo, {
      commit: upstreamCommit,
      tag: upstreamTag,
      url: typeof o['upstream-url'] === 'string' ? o['upstream-url'] : '',
    });
    note(`selected baseline ${upstreamTag} = ${upstreamCommit} (${how})`);
  }
  const replayed = upstreamCommit !== pinnedBase;
  const baseTree = gitOut(repo, ['rev-parse', `${upstreamCommit}^{tree}`]);
  log(`  baseline   : ${upstreamTag} = ${upstreamCommit}`);
  log(`  base tree  : ${baseTree}`);
  if (typeof manifest.baseTree === 'string') {
    if (manifest.baseTree !== baseTree) {
      fail(
        `the tree of ${upstreamTag} (${upstreamCommit.slice(0, 12)}) is ${baseTree}, the manifest pins ` +
          `${manifest.baseTree}. A different tree under the same name means the tag moved or the wrong ` +
          'commit was selected.',
      );
    }
    ok(`baseline tree ${baseTree} matches the pinned baseTree`);
  } else {
    note(`the manifest pins no baseTree; the tree this series produces is pinned below`);
  }

  // ---- apply the series in a throwaway index -----------------------------
  // The index lives in a temp directory, so no ref, no branch and no working
  // tree of this repository changes: the patches are applied to a private copy
  // of the baseline's index, and the blobs that copy produces are unreferenced.
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'onebot-series-'));
  const env = {
    GIT_INDEX_FILE: path.join(tmp, 'index'),
    GIT_AUTHOR_NAME: SERIES_IDENTITY.name,
    GIT_AUTHOR_EMAIL: SERIES_IDENTITY.email,
    GIT_COMMITTER_NAME: SERIES_IDENTITY.name,
    GIT_COMMITTER_EMAIL: SERIES_IDENTITY.email,
  };

  try {
    gitOut(repo, ['read-tree', upstreamCommit], { env });

    const touched = new Set();
    let versionPatch = null;
    for (let i = 0; i < series.length; i += 1) {
      const want = series[i];
      const name = path.basename(patchFiles[i]);
      const text = patchTexts[i];
      for (const p of patchPaths(text)) touched.add(p);
      const v = versionOnlyPatch(text);
      if (v) {
        if (versionPatch) {
          fail(`the series carries two version patches (${versionPatch.name} and ${name}); it may carry one`);
        }
        versionPatch = { ...v, name, index: want.index };
        continue;
      }
      const applied = gitSafe(repo, ['apply', '--cached', '--whitespace=nowarn', '--', patchFiles[i]], { env });
      if (applied.code !== 0) {
        fail(
          `patch ${want.index} (${name}) does not apply to ${upstreamTag} (${upstreamCommit.slice(0, 12)}) as written:\n` +
            `${(applied.stderr || applied.stdout).trim()}\n` +
            'This check resolves nothing on its own: no --3way, no fuzz, no --reject. A patch that no longer ' +
            'applies has to be regenerated by hand, reviewed, and committed together with an updated ' +
            '.github/onebot/series-manifest.json.',
        );
      }
      ok(`patch ${want.index} ${name} applied unchanged`);
    }

    // ---- the version patch: synthesized from the selected baseline ------
    if (!versionPatch) {
      fail(
        'the series carries no version patch, so the fork version the manifest pins ' +
          `(${manifest.patchVersion}) cannot be produced from an official baseline`,
      );
    }
    if (versionPatch.from !== manifest.patchBaseVersion || versionPatch.to !== manifest.patchVersion) {
      fail(
        `${versionPatch.name} rewrites the version ${versionPatch.from} -> ${versionPatch.to}, the manifest ` +
          `pins ${manifest.patchBaseVersion} -> ${manifest.patchVersion}`,
      );
    }
    const suffix = versionSuffix(manifest);
    const basePkg = gitRaw(repo, ['show', ':package.json'], { env });
    let baseVersion;
    try {
      baseVersion = String(JSON.parse(basePkg).version ?? '');
    } catch (err) {
      fail(`the baseline's package.json is not valid JSON: ${err.message}`);
    }
    if (!/^\d+\.\d+\.\d+$/.test(baseVersion)) {
      fail(
        `the baseline's package.json version is ${JSON.stringify(baseVersion)}, expected a plain X.Y.Z: a ` +
          'baseline that already carries a suffix is not an official release',
      );
    }
    const patchVersion = `${baseVersion}${suffix}`;
    const versionLine = new RegExp(`("version"\\s*:\\s*)"${baseVersion.replace(/\./g, '\\.')}"`);
    if (!versionLine.test(basePkg)) fail(`the baseline's package.json has no "version": "${baseVersion}" line`);
    const newPkg = basePkg.replace(versionLine, `$1"${patchVersion}"`);
    const mode = gitOut(repo, ['ls-files', '-s', '--', 'package.json'], { env }).split(/\s+/)[0] || '100644';
    const newBlob = gitOut(repo, ['hash-object', '-w', '--stdin'], { env, input: newPkg });
    gitOut(repo, ['update-index', '--cacheinfo', `${mode},${newBlob},package.json`], { env });
    ok(
      `patch ${versionPatch.index} ${versionPatch.name} is the version patch: synthesized ` +
        `${baseVersion} -> ${patchVersion} from the selected baseline (suffix ${suffix})`,
    );

    // ---- the resulting tree ---------------------------------------------
    const tree = gitOut(repo, ['write-tree'], { env });
    const changed = gitOut(repo, ['diff-tree', '-r', '--name-only', '--no-commit-id', baseTree, tree])
      .split('\n')
      .filter(Boolean);
    const unexpected = changed.filter((p) => !touched.has(p));
    const untouched = [...touched].filter((p) => !changed.includes(p));
    if (unexpected.length || untouched.length) {
      fail(
        'the applied tree differs from the baseline in ways the series does not name:\n' +
          (unexpected.length ? `  changed but named by no patch: ${unexpected.join(', ')}\n` : '') +
          (untouched.length ? `  named by a patch but unchanged: ${untouched.join(', ')}\n` : '') +
          'Only the paths the patch files name may change.',
      );
    }
    ok(`${changed.length} file(s) changed — exactly the paths the ${series.length} patch files name`);

    if (!replayed) {
      if (manifest.finalTree && tree !== manifest.finalTree) {
        fail(
          `applying the series to the pinned base ${manifest.baseTag} gives tree ${tree}, the manifest pins ` +
            `${manifest.finalTree}.\n` +
            'On the pinned baseline the applied tree must be byte-identical to the reviewed one. If a patch ' +
            'was regenerated on purpose, update the manifest in the same commit.',
        );
      }
      if (manifest.finalTree) ok(`tree ${tree} matches the pinned finalTree`);
      if (typeof manifest.finalTreeFileCount === 'number') {
        const files = gitOut(repo, ['ls-files'], { env }).split('\n').filter(Boolean).length;
        if (files !== manifest.finalTreeFileCount) {
          fail(`the applied tree holds ${files} file(s), the manifest pins ${manifest.finalTreeFileCount}`);
        }
        ok(`${files} file(s) in the applied tree`);
      }
    } else {
      note(
        `tree ${tree} is the result on ${upstreamTag}, which is not the pinned baseline: a new baseline means a ` +
          'new tree, and the patch-ids above are what proves the series itself is unchanged',
      );
    }

    if (typeof o['assert-tree'] === 'string') {
      if (o['assert-tree'] !== tree) fail(`--assert-tree ${o['assert-tree']} but this tree is ${tree}`);
      ok(`tree ${tree} equals the gated tree`);
    }

    // ---- a reproducible id for the applied state -------------------------
    // Identity and date are pinned, so the verify job and the build job derive
    // the same sha from the same baseline and the same patch series.
    const stamp = `${gitOut(repo, ['log', '-1', '--format=%ct', upstreamCommit])} +0000`;
    const commit = gitOut(repo, ['commit-tree', tree, '-p', upstreamCommit, '-F', '-'], {
      env: { ...env, GIT_AUTHOR_DATE: stamp, GIT_COMMITTER_DATE: stamp },
      input: `chore(release): ${patchVersion} on ${upstreamTag}\n\nApplied from .github/onebot/patches by verify-series.\n`,
    });
    if (typeof o['assert-commit'] === 'string') {
      if (o['assert-commit'] !== commit) {
        fail(`--assert-commit ${o['assert-commit']} but this applied state is ${commit}`);
      }
      ok(`applied state ${commit} equals the gated one`);
    }

    // ---- version ---------------------------------------------------------
    const pkg = JSON.parse(gitRaw(repo, ['show', ':package.json'], { env }));
    if (pkg.version !== patchVersion) {
      fail(`the applied package.json version is ${JSON.stringify(pkg.version)}, expected ${patchVersion}`);
    }
    ok(`package.json version ${pkg.version}`);

    // ---- materialize the applied tree for the build ----------------------
    if (typeof o['tree-dir'] === 'string') {
      const treeDir = path.resolve(o['tree-dir']);
      const marker = path.join(treeDir, '.onebot-tree');
      if (fs.existsSync(treeDir) && fs.readdirSync(treeDir).length > 0 && !fs.existsSync(marker)) {
        fail(
          `--tree-dir ${treeDir} exists, is not empty and was not created by verify-series; refusing to ` +
            'overwrite a directory this check does not own',
        );
      }
      fs.rmSync(treeDir, { recursive: true, force: true });
      fs.mkdirSync(treeDir, { recursive: true });
      gitOut(repo, ['checkout-index', '--all', '--force', `--prefix=${treeDir.split(path.sep).join('/')}/`], { env });
      const written = countFiles(treeDir);
      const expected = gitOut(repo, ['ls-files'], { env }).split('\n').filter(Boolean).length;
      if (written !== expected) fail(`--tree-dir holds ${written} file(s), the applied tree has ${expected}`);
      fs.writeFileSync(marker, `${tree}\n`, 'utf8');
      ok(`materialized ${written} file(s) into ${treeDir}`);
    }

    const result = {
      ok: true,
      commit,
      tree,
      baseTree,
      baseVersion,
      replayed,
      upstreamTag,
      upstreamCommit,
      patchVersion,
      seriesCount: series.length,
      patches: patchFiles.map((f) => path.basename(f)),
    };
    writeOutputs(o['github-output'], {
      commit: result.commit,
      tree: result.tree,
      base_tree: result.baseTree,
      base_version: result.baseVersion,
      replayed: result.replayed,
      upstream_tag: result.upstreamTag,
      upstream_commit: result.upstreamCommit,
      patch_version: result.patchVersion,
      series_count: result.seriesCount,
    });
    return result;
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

// --------------------------------------------------------------------------
// verify-anchors — static half of the OneBot compatibility gate
// --------------------------------------------------------------------------
function allRequiredTests(cfg) {
  const out = [];
  for (const def of Object.values(cfg.groups ?? {})) out.push(...(def.tests ?? []));
  return out;
}

function verifyAnchors(argv) {
  const o = parseArgs(argv);
  const repo = path.resolve(o.repo ?? '.');
  const anchorsFile = path.resolve(o.anchors ?? '.github/onebot/compat-anchors.json');
  const cfg = readJson(anchorsFile);

  if (cfg.schema !== 'alma-onebot-compat-anchors/1') {
    fail(`compat anchors schema is ${JSON.stringify(cfg.schema)}, expected "alma-onebot-compat-anchors/1"`);
  }

  group('OneBot compat gate · static anchors');

  const problems = [];
  const onebotDir = path.join(repo, 'server-go', 'internal', 'onebot');
  let testText = '';
  try {
    testText = fs
      .readdirSync(onebotDir)
      .filter((f) => f.endsWith('_test.go'))
      .sort()
      .map((f) => fs.readFileSync(path.join(onebotDir, f), 'utf8'))
      .join('\n');
  } catch {
    problems.push(`cannot read ${path.relative(repo, onebotDir)} — the OneBot package is missing from this tree`);
  }

  const cache = new Map();
  const readFile = (rel) => {
    if (!cache.has(rel)) {
      let text = null;
      try {
        text = fs.readFileSync(path.join(repo, rel), 'utf8');
      } catch {
        text = null;
      }
      cache.set(rel, text);
    }
    return cache.get(rel);
  };

  for (const [name, def] of Object.entries(cfg.groups ?? {})) {
    let bad = 0;
    for (const s of def.symbols ?? []) {
      const text = readFile(s.file);
      if (text === null) {
        problems.push(`${name}: missing file ${s.file}`);
        bad += 1;
      } else if (!text.includes(s.text)) {
        problems.push(`${name}: missing symbol ${s.file}: ${s.text}`);
        bad += 1;
      }
    }
    for (const t of def.tests ?? []) {
      if (!new RegExp(`^func ${t}\\(`, 'm').test(testText)) {
        problems.push(`${name}: missing Go test func ${t}`);
        bad += 1;
      }
    }
    const symbolCount = (def.symbols ?? []).length;
    const testCount = (def.tests ?? []).length;
    if (bad === 0) ok(`${name} (${def.title}): ${symbolCount} symbol(s), ${testCount} test(s)`);
    else log(`  [FAIL] ${name} (${def.title}): ${bad} problem(s)`);
  }

  if (problems.length > 0) {
    fail(`OneBot compat gate failed (static anchors):\n - ${problems.join('\n - ')}`);
  }

  const tests = allRequiredTests(cfg);
  ok(`${tests.length} named Go tests required across ${Object.keys(cfg.groups ?? {}).length} group(s)`);

  writeOutputs(o['github-output'], {
    go_test_regex: `^(${tests.join('|')})$`,
    test_count: tests.length,
  });
  return { ok: true, tests: tests.length, groups: Object.keys(cfg.groups ?? {}).length };
}

// --------------------------------------------------------------------------
// assert-gotest — behavioral half of the OneBot compatibility gate
// --------------------------------------------------------------------------
function assertGotest(argv) {
  const o = parseArgs(argv);
  if (typeof o.log !== 'string') fail('assert-gotest needs --log <file>');
  const logFile = path.resolve(o.log);
  const anchorsFile = path.resolve(o.anchors ?? '.github/onebot/compat-anchors.json');
  const cfg = readJson(anchorsFile);
  const required = allRequiredTests(cfg);

  group('OneBot compat gate · named Go tests');

  const text = fs.readFileSync(logFile, 'utf8');
  const passed = new Set();
  const failed = new Set();
  for (const line of text.split(/\r?\n/)) {
    const m = /^--- (PASS|FAIL): (\S+)/.exec(line);
    if (!m) continue;
    if (m[1] === 'PASS') passed.add(m[2]);
    else failed.add(m[2]);
  }

  const failedRequired = required.filter((t) => failed.has(t));
  const missing = required.filter((t) => !passed.has(t) && !failed.has(t));

  if (/no tests to run/i.test(text)) {
    fail('`go test` reported "no tests to run" — the -run filter matched nothing, so the gate proved nothing');
  }
  const problems = [];
  if (failedRequired.length > 0) problems.push(`failed: ${failedRequired.join(', ')}`);
  if (missing.length > 0) problems.push(`did not report PASS: ${missing.join(', ')}`);
  if (problems.length > 0) {
    fail(`OneBot compat gate failed (go tests): ${problems.join('; ')}`);
  }

  for (const [name, def] of Object.entries(cfg.groups ?? {})) {
    const total = (def.tests ?? []).length;
    const good = (def.tests ?? []).filter((t) => passed.has(t)).length;
    ok(`${name} (${def.title}): ${good}/${total}`);
  }
  ok(`${required.length}/${required.length} named Go tests passed`);
  return { ok: true, testsPassed: required.length };
}

// --------------------------------------------------------------------------
// stage — the artifact boundary
// --------------------------------------------------------------------------
const REQUIRED_ARTIFACTS = [
  { from: 'desktop-native/Alma.exe', to: 'Alma.exe', label: 'desktop app (Go)' },
  { from: 'bin/server.mjs', to: 'alma-server/server.mjs', label: 'Node server bundle' },
];

const OPTIONAL_ARTIFACTS = [
  { from: 'server-go/alma-server.exe', to: 'alma-server/alma-server.exe', label: 'Go server' },
];

const OPTIONAL_GLOBS = [
  { dir: 'bin', match: /\.worker\.js$/i, toDir: 'alma-server', label: 'server workers' },
  { dir: 'desktop-native/build/web', match: null, toDir: 'web', label: 'browser UI', recursive: true },
];

function sha256File(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

function copyInto(repo, fromRel, outDir, toRel) {
  const src = path.join(repo, fromRel);
  const dst = path.join(outDir, toRel);
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  fs.copyFileSync(src, dst);
  return { path: toRel, bytes: fs.statSync(dst).size, sha256: sha256File(dst) };
}

function stage(argv) {
  const o = parseArgs(argv);
  const repo = path.resolve(o.repo ?? '.');
  if (typeof o.out !== 'string') fail('stage needs --out <dir>');
  const outDir = path.resolve(o.out);

  group('Stage candidate · artifact boundary');

  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { recursive: true });

  const files = [];
  for (const spec of REQUIRED_ARTIFACTS) {
    if (!fs.existsSync(path.join(repo, spec.from))) {
      fail(
        `the build did not produce ${spec.from} (${spec.label}). A candidate without it is not a ` +
          'candidate — refusing to stage anything.',
      );
    }
    const f = copyInto(repo, spec.from, outDir, spec.to);
    files.push({ ...f, label: spec.label });
    ok(`${spec.to} (${f.bytes} bytes, sha256 ${f.sha256.slice(0, 12)})`);
  }
  for (const spec of OPTIONAL_ARTIFACTS) {
    if (!fs.existsSync(path.join(repo, spec.from))) {
      note(`${spec.from} (${spec.label}) not present — skipped`);
      continue;
    }
    const f = copyInto(repo, spec.from, outDir, spec.to);
    files.push({ ...f, label: spec.label });
    ok(`${spec.to} (${f.bytes} bytes, sha256 ${f.sha256.slice(0, 12)})`);
  }
  for (const glob of OPTIONAL_GLOBS) {
    const dir = path.join(repo, glob.dir);
    if (!fs.existsSync(dir)) {
      note(`${glob.dir}/ (${glob.label}) not present — skipped`);
      continue;
    }
    const entries = glob.recursive
      ? fs.readdirSync(dir, { recursive: true, withFileTypes: true })
      : fs.readdirSync(dir, { withFileTypes: true });
    let count = 0;
    for (const e of entries) {
      if (!e.isFile()) continue;
      if (glob.match && !glob.match.test(e.name)) continue;
      const rel = path.relative(dir, path.join(e.parentPath ?? e.path ?? dir, e.name)).split(path.sep).join('/');
      const f = copyInto(repo, `${glob.dir}/${rel}`, outDir, `${glob.toDir}/${rel}`);
      files.push({ ...f, label: glob.label });
      count += 1;
    }
    if (count === 0) note(`${glob.dir}/ (${glob.label}) matched no files`);
    else ok(`${glob.dir}/ (${glob.label}): ${count} file(s) -> ${glob.toDir}/`);
  }

  const manifest = {
    schema: 'alma-onebot-candidate/1',
    generatedAt: new Date().toISOString(),
    version: typeof o.version === 'string' ? o.version : null,
    fork: {
      commit: typeof o.commit === 'string' ? o.commit : null,
      tree: typeof o.tree === 'string' ? o.tree : null,
    },
    upstream: {
      tag: typeof o['upstream-tag'] === 'string' ? o['upstream-tag'] : null,
      commit: typeof o['upstream-commit'] === 'string' ? o['upstream-commit'] : null,
    },
    gates: {
      onebotCompat: typeof o.gate === 'string' ? o.gate : null,
      note: 'The build job only runs after the patch-source check and the OneBot compat gate passed.',
    },
    files: files.map((f) => ({ path: f.path, bytes: f.bytes, sha256: f.sha256, label: f.label })),
    install: {
      installed: false,
      installerIncluded: false,
      note:
        'This is a CANDIDATE build artifact. A green workflow run installs nothing on any machine. ' +
        'Publishing a Release and updating a running Alma are separate human steps, done from the ' +
        'Alma OneBot updater with the confirmation dialogs.',
    },
  };

  fs.writeFileSync(path.join(outDir, 'BUILD-MANIFEST.json'), `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

  const sums = [`${sha256File(path.join(outDir, 'BUILD-MANIFEST.json'))}  BUILD-MANIFEST.json`];
  for (const f of [...files].sort((a, b) => a.path.localeCompare(b.path))) {
    sums.push(`${f.sha256}  ${f.path}`);
  }
  fs.writeFileSync(path.join(outDir, 'SHA256SUMS.txt'), `${sums.join('\n')}\n`, 'utf8');

  const sumHash = sha256File(path.join(outDir, 'SHA256SUMS.txt'));
  ok(`BUILD-MANIFEST.json + SHA256SUMS.txt (${sums.length} entries)`);
  log(`  candidate dir : ${outDir}`);
  log(`  SHA256SUMS    : ${sumHash}`);
  log('  installed     : NO — this is an artifact, not an installation');

  writeOutputs(o['github-output'], {
    candidate_dir: outDir,
    candidate_sha256: sumHash,
    candidate_version: manifest.version ?? '',
    file_count: files.length,
  });
  return { ok: true, outDir, sha256: sumHash, files: files.length };
}

// --------------------------------------------------------------------------
// The native updater's feed contract (desktop-native/internal/nupdate)
//
// A Windows x64 build is published as two files next to each other:
//
//   alma-<version>-win-x64.zip   the update itself: one top-level Alma/
//                                directory holding Alma.exe (soleEntry +
//                                verifyApp in update.go)
//   latest.yml                   the generic feed (FeedName("latest",
//                                "windows", "amd64") = "latest.yml"), with
//                                product: alma-native and one files: entry
//                                per artifact: url/sha512 (base64 of the
//                                SHA-512 digest)/size
//
// The updater resolves a relative files[].url against the feed's own URL, so
// "alma-<version>-win-x64.zip" resolves next to latest.yml wherever the feed
// is hosted — which is what makes the same two files work under a Release's
// .../releases/latest/download/ without an account name baked into them.
// Download checks size and sha512 against the feed before unpacking.
// --------------------------------------------------------------------------
const FEED_PRODUCT = 'alma-native-onebot'; // the fork's own product (nupdate/fork_test.go)
const OFFICIAL_PRODUCT = 'alma-native'; // nupdate.Product — refused for a fork build
const FEED_SOURCE = 'fork'; // nupdate.SourceFork
const OFFICIAL_FEED_HOST = 'updates.alma.now'; // nupdate.DefaultURL's host
const FEED_CHANNEL = 'latest';
const FEED_NAME = `${FEED_CHANNEL}.yml`; // FeedName(channel, "windows", amd64)
const ARTIFACT_PREFIX = 'alma';
const ZIP_TOP = 'Alma'; // the single top-level directory soleEntry requires
const ZIP_TOP_EXE = 'Alma.exe';
const APP_UPDATE_YML = 'app-update.yml'; // nupdate.ConfigFile
const SIGN_KEY_ENV = 'ALMA_UPDATE_SIGNING_KEY';
const PUBKEY_ENV = 'ALMA_UPDATE_PUBKEY'; // nupdate.PublicKeyEnv

// The packaged Windows app, as cmd/almapack/stage.go lays it out next to
// Alma.exe (PACKAGING.md). A zip missing any of these is not an Alma that
// starts, let alone one the updater may swap in: the build refuses instead.
const APP_REQUIRED_FILES = [
  { path: 'Alma.exe', label: 'the desktop app' },
  { path: APP_UPDATE_YML, label: 'the update feed config (nupdate.ConfigFile)' },
  { path: 'alma-screen.exe', label: 'the Alma Screen service (Windows)' },
  { path: 'alma-server/VERSION', label: 'the server VERSION stamp' },
  { path: 'alma-server/runtime/alma-server.exe', label: 'the bundled Node runtime' },
  { path: 'alma-server/lib/server.mjs', label: 'the Node server bundle' },
  { path: 'alma-server/go/alma-server.exe', label: 'the Go server in front of Node' },
  { path: 'alma-server/resources/web/index.html', label: 'the browser UI' },
];
const APP_REQUIRED_DIRS = [
  { path: 'alma-server/lib/node_modules', label: 'the runtime node_modules' },
];
const APP_REQUIRED_GLOBS = [
  { dir: 'alma-server/lib', match: /\.worker\.js$/i, label: 'the server worker bundles' },
];

/** electron-builder's artifact name for a Windows x64 zip (z1_latest.go). */
function artifactName(version) {
  return `${ARTIFACT_PREFIX}-${version}-win-x64.zip`;
}

// ---- Ed25519 over the zip's raw SHA-512 digest (nupdate/fork.go) ----------
// The feed's `signature:` is an Ed25519 signature over the artifact's RAW
// SHA-512 digest — the 64 bytes the `sha512:` field is the base64 of — and
// `publicKey:` is the raw 32-byte public key in base64. Node's crypto speaks
// Ed25519 but wants DER, so the two fixed prefixes below wrap the raw bytes.
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

/** nupdate.ParsePublicKey: base64 of 32 raw bytes, nothing else. */
function parsePublicKey(text, what = 'public key') {
  const t = String(text ?? '').trim();
  if (t === '') fail(`${what} is empty: a fork feed needs one (nupdate.ParsePublicKey)`);
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(t) || t.length % 4 !== 0) {
    fail(`${what} is not base64 (nupdate.ParsePublicKey)`);
  }
  const raw = Buffer.from(t, 'base64');
  if (raw.toString('base64') !== t) fail(`${what} is not canonical base64`);
  if (raw.length !== 32) fail(`${what} is ${raw.length} bytes, an Ed25519 key is 32`);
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

/** The signing key, from the environment: base64 of a 32-byte seed or a
 *  64-byte seed||public key. It is never echoed, never written anywhere. */
function readSigningKey(envName) {
  const text = String(process.env[envName] ?? '').trim();
  if (text === '') {
    fail(
      `no signing key: $${envName} is empty. Without it a build is a CANDIDATE only — ` +
        'nothing is signed, so nothing may be published as a draft release.',
    );
  }
  const raw = Buffer.from(text, 'base64');
  if (raw.toString('base64') !== text.replace(/\s+/g, '')) {
    fail(`$${envName} is not base64`);
  }
  if (raw.length !== 32 && raw.length !== 64) {
    fail(`$${envName} is ${raw.length} bytes; an Ed25519 key is a 32-byte seed or 64 bytes seed||public`);
  }
  const seed = raw.subarray(0, 32);
  const keyObject = crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: 'der',
    type: 'pkcs8',
  });
  const spki = crypto.createPublicKey(keyObject).export({ format: 'der', type: 'spki' });
  return { keyObject, seed, raw, publicRaw: spki.subarray(spki.length - 32) };
}

function signDigest(privateKeyObject, digest64) {
  return crypto.sign(null, digest64, privateKeyObject).toString('base64');
}

/** nupdate.VerifyDigest, with the failure reasons it reports. */
function verifyDigest(publicKeyObject, digest64, signatureB64) {
  const sig = String(signatureB64 ?? '').trim();
  if (sig === '') return 'carries no signature';
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(sig) || sig.length % 4 !== 0) return 'signature is not base64';
  const b = Buffer.from(sig, 'base64');
  if (b.length !== 64) return `signature is ${b.length} bytes, an Ed25519 signature is 64`;
  if (!crypto.verify(null, digest64, publicKeyObject, b)) {
    return 'the signature does not verify with the pinned public key';
  }
  return '';
}

// ---- app-update.yml: nupdate.ConfigYAML / Config.applyConfig --------------
function unquoteFeedScalar(v) {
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

/** nupdate.ConfigYAML, byte for byte: what the packager writes next to the exe. */
function appUpdateYaml(o) {
  const product = o.product || OFFICIAL_PRODUCT;
  const lines = [
    "# Written by cmd/almapack: the native app's update feed (see PACKAGING.md).",
    'provider: generic',
    `url: ${quoteFeedScalar(o.url)}`,
    `channel: ${quoteFeedScalar(o.channel)}`,
    `product: ${quoteFeedScalar(product)}`,
  ];
  if (o.source && o.source !== 'upstream') lines.push(`source: ${quoteFeedScalar(o.source)}`);
  if (o.publicKey) lines.push(`publicKey: ${quoteFeedScalar(o.publicKey)}`);
  return `${lines.join('\n')}\n`;
}

/** nupdate.Config.applyConfig, the subset app-update.yml carries. */
function parseAppUpdateYaml(text) {
  const out = { url: '', channel: '', product: '', source: '', publicKey: '' };
  for (const raw of String(text).replace(/\r\n?/g, '\n').split('\n')) {
    const line = raw.trim();
    if (line === '' || line.startsWith('#')) continue;
    const colon = line.indexOf(':');
    if (colon < 0) continue;
    const key = line.slice(0, colon).trim();
    const value = unquoteFeedScalar(line.slice(colon + 1));
    if (key === 'url') out.url = value;
    else if (key === 'channel') out.channel = value;
    else if (key === 'product') out.product = value;
    else if (key === 'source') out.source = value;
    else if (key === 'publicKey') out.publicKey = value;
  }
  return out;
}

/** The base a fork feed must live under: <server>/<owner>/<repo>/releases/latest/download/ */
function checkFeedBaseUrl(url, what = '--feed-url') {
  const raw = String(url ?? '').trim();
  if (raw === '') fail(`${what} is empty: a fork build must name its own feed (nupdate/fork.go)`);
  if (!/^https:\/\/[A-Za-z0-9.-]+\/[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+\/releases\/latest\/download\/$/.test(raw)) {
    fail(
      `${what} ${JSON.stringify(raw)} is not a GitHub release feed base. A fork build publishes its ` +
        'feed as release assets, so the base is <server>/<owner>/<repo>/releases/latest/download/',
    );
  }
  const host = raw.replace(/^https:\/\//, '').split('/')[0].toLowerCase();
  if (host === OFFICIAL_FEED_HOST || host.endsWith(`.${OFFICIAL_FEED_HOST}`)) {
    fail(`${what} points at the official feed (${OFFICIAL_FEED_HOST}); a fork build must never read it`);
  }
  return raw;
}

/** nupdate.Config.validateFeed for `source: fork`: what the app would refuse. */
function checkForkConfig(cfg, problems) {
  if (cfg.source !== FEED_SOURCE) {
    problems.push(`${APP_UPDATE_YML}: source is ${JSON.stringify(cfg.source)}, a fork build needs ${FEED_SOURCE}`);
  }
  if (cfg.url === '') {
    problems.push(`${APP_UPDATE_YML}: no url — a fork build never falls back to the official feed`);
  } else {
    try {
      checkFeedBaseUrl(cfg.url, `${APP_UPDATE_YML} url`);
    } catch (err) {
      problems.push(err.message);
    }
  }
  if (cfg.product === '' || cfg.product === OFFICIAL_PRODUCT) {
    problems.push(
      `${APP_UPDATE_YML}: product is ${JSON.stringify(cfg.product)}; a fork build needs a product of ` +
        `its own (${FEED_PRODUCT}), never ${OFFICIAL_PRODUCT}`,
    );
  }
  if (cfg.publicKey === '') {
    problems.push(`${APP_UPDATE_YML}: no publicKey — an unsigned artifact is never installed`);
  } else {
    try {
      parsePublicKey(cfg.publicKey, `${APP_UPDATE_YML} publicKey`);
    } catch (err) {
      problems.push(err.message);
    }
  }
  return problems;
}

function sha512Base64(buffer) {
  return crypto.createHash('sha512').update(buffer).digest('base64');
}

// ---- a minimal zip writer, so the job installs nothing --------------------
const CRC32_TABLE = (() => {
  const table = new Int32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[i] = c;
  }
  return table;
})();

function crc32(buffer) {
  let c = -1;
  for (let i = 0; i < buffer.length; i += 1) c = CRC32_TABLE[(c ^ buffer[i]) & 0xff] ^ (c >>> 8);
  return (c ^ -1) >>> 0;
}

const ZIP_DOS_TIME = 0; // 00:00:00
const ZIP_DOS_DATE = 0x0021; // 1980-01-01: a fixed timestamp makes the zip reproducible

/**
 * Write a zip of `entries` ([{ name, data|null, dir }]) to `buf` chunks.
 * Deflate for files, one entry per directory, UTF-8 names, no timestamps.
 */
function zipChunks(entries) {
  const chunks = [];
  const central = [];
  let offset = 0;
  for (const e of entries) {
    const nameBuf = Buffer.from(e.name, 'utf8');
    const raw = e.dir ? Buffer.alloc(0) : e.data;
    const method = !e.dir && raw.length > 0 ? 8 : 0;
    const body = method === 8 ? zlib.deflateRawSync(raw, { level: 9 }) : raw;
    const crc = e.dir ? 0 : crc32(raw);
    if (raw.length > 0xffffffff || body.length > 0xffffffff) {
      fail(`${e.name} is larger than 4 GiB; this writer does not emit zip64`);
    }
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4); // version needed to extract
    local.writeUInt16LE(0x0800, 6); // names are UTF-8
    local.writeUInt16LE(method, 8);
    local.writeUInt16LE(ZIP_DOS_TIME, 10);
    local.writeUInt16LE(ZIP_DOS_DATE, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(body.length, 18);
    local.writeUInt32LE(raw.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);
    chunks.push(local, nameBuf, body);

    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(0x031e, 4); // made by: unix, 3.0 — the mode bits below say dir/file
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(0x0800, 8);
    cd.writeUInt16LE(method, 10);
    cd.writeUInt16LE(ZIP_DOS_TIME, 12);
    cd.writeUInt16LE(ZIP_DOS_DATE, 14);
    cd.writeUInt32LE(crc, 16);
    cd.writeUInt32LE(body.length, 20);
    cd.writeUInt32LE(raw.length, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    cd.writeUInt16LE(0, 30);
    cd.writeUInt16LE(0, 32);
    cd.writeUInt16LE(0, 34);
    cd.writeUInt16LE(0, 36);
    cd.writeUInt32LE((((e.dir ? 0o40755 : 0o100644) << 16) | (e.dir ? 0x10 : 0)) >>> 0, 38);
    cd.writeUInt32LE(offset, 42);
    central.push(cd, nameBuf);

    offset += local.length + nameBuf.length + body.length;
    if (offset > 0xffffffff) fail('the archive would need zip64; this writer does not emit it');
  }

  const centralBuf = Buffer.concat(central);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);
  return [...chunks, centralBuf, eocd];
}

/** The entry names of a zip, read from its central directory. */
function zipEntryNames(file) {
  const buf = fs.readFileSync(file);
  let eocdAt = -1;
  const floor = Math.max(0, buf.length - 0x10000 - 22);
  for (let i = buf.length - 22; i >= floor; i -= 1) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocdAt = i;
      break;
    }
  }
  if (eocdAt < 0) fail(`${file} has no zip end-of-central-directory record`);
  const count = buf.readUInt16LE(eocdAt + 10);
  const size = buf.readUInt32LE(eocdAt + 12);
  const start = buf.readUInt32LE(eocdAt + 16);
  if (start + size > buf.length) fail(`${file}: central directory is outside the file`);
  const names = [];
  let p = start;
  for (let i = 0; i < count; i += 1) {
    if (buf.readUInt32LE(p) !== 0x02014b50) fail(`${file}: bad central directory entry ${i}`);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    names.push(buf.subarray(p + 46, p + 46 + nameLen).toString('utf8'));
    p += 46 + nameLen + extraLen + commentLen;
  }
  return names;
}

// ---- the feed, written and read the way nupdate does ----------------------
/** nupdate's quote(): plain when unambiguous, else single-quoted. */
function quoteFeedScalar(s) {
  if (s === '') return "''";
  let plain = true;
  for (const ch of s) {
    if (!/[A-Za-z0-9\-_./+=]/.test(ch)) {
      plain = false;
      break;
    }
  }
  if (plain && !/^[-+=]/.test(s)) return s;
  return `'${s.replace(/'/g, "''")}'`;
}

/** nupdate.Marshal: the electron-builder layout ParseFeed reads back. */
function marshalFeed(feed) {
  const lines = [`version: ${quoteFeedScalar(feed.version)}`];
  if (feed.product) lines.push(`product: ${quoteFeedScalar(feed.product)}`);
  lines.push('files:');
  for (const f of feed.files) {
    lines.push(`  - url: ${quoteFeedScalar(f.url)}`);
    lines.push(`    sha512: ${quoteFeedScalar(f.sha512)}`);
    lines.push(`    size: ${f.size}`);
    if (f.signature) {
      // fork.go: an Ed25519 signature over the artifact's raw SHA-512 digest.
      // electron-updater ignores the field; a fork build requires it.
      lines.push(`    signature: ${quoteFeedScalar(f.signature)}`);
    }
  }
  if (feed.path) lines.push(`path: ${quoteFeedScalar(feed.path)}`);
  if (feed.path) lines.push(`sha512: ${quoteFeedScalar(feed.sha512)}`);
  if (feed.releaseDate) lines.push(`releaseDate: '${feed.releaseDate}'`);
  const notes = String(feed.releaseNotes ?? '').replace(/\n+$/, '');
  if (notes !== '') {
    lines.push('releaseNotes: |');
    for (const l of notes.split('\n')) lines.push(l === '' ? '' : `  ${l}`);
  }
  return `${lines.join('\n')}\n`;
}

/**
 * nupdate.ParseFeed's subset of YAML, reimplemented: top-level scalars plus
 * the `files:` list of url/sha512/size maps, and nothing else. A feed that
 * needs more than this is one the updater cannot read either.
 */
function parseFeed(text) {
  const stream = text.replace(/\r\n?/g, '\n').split('\n');
  const feed = { version: '', product: '', files: [], path: '', sha512: '', releaseDate: '', releaseNotes: '' };

  const unquote = (v) => {
    if (v.length >= 2) {
      if (v.startsWith("'") && v.endsWith("'")) return v.slice(1, -1).replace(/''/g, "'");
      if (v.startsWith('"') && v.endsWith('"')) {
        try {
          return JSON.parse(v);
        } catch {
          return v.slice(1, -1);
        }
      }
    }
    const hash = v.indexOf(' #');
    return hash >= 0 ? v.slice(0, hash).trim() : v;
  };

  for (let i = 0; i < stream.length; i += 1) {
    const line = stream[i];
    const trimmed = line.trim();
    if (trimmed === '' || trimmed.startsWith('#')) continue;
    if (line[0] === ' ' || line[0] === '\t' || line[0] === '-') {
      fail(`feed line ${i + 1}: unexpected indentation`);
    }
    const colon = line.indexOf(':');
    if (colon < 0) fail(`feed line ${i + 1}: no key`);
    const key = line.slice(0, colon).trim();
    const rest = line.slice(colon + 1).trim();

    if (key === 'files' && rest === '') {
      let cur = null;
      while (i + 1 < stream.length) {
        const next = stream[i + 1];
        const t = next.trim();
        if (t === '') {
          i += 1;
          continue;
        }
        if (next[0] !== ' ' && next[0] !== '-') break;
        i += 1;
        let body = t;
        if (t === '-' || t.startsWith('- ')) {
          feed.files.push({ url: '', sha512: '', size: -1, signature: '' });
          cur = feed.files[feed.files.length - 1];
          body = t.slice(1).trim();
          if (body === '') continue;
        }
        if (cur === null) fail(`feed line ${i + 1}: files entry outside a list item`);
        const c = body.indexOf(':');
        if (c < 0) fail(`feed line ${i + 1}: no key`);
        const k = body.slice(0, c).trim();
        const v = unquote(body.slice(c + 1).trim());
        if (k === 'url') cur.url = v;
        else if (k === 'sha512') cur.sha512 = v;
        else if (k === 'signature') cur.signature = v;
        else if (k === 'size') {
          if (!/^\d+$/.test(v)) fail(`feed line ${i + 1}: size ${JSON.stringify(v)}`);
          cur.size = Number(v);
        }
      }
      continue;
    }

    let value;
    if (/^[|>][-+]?$/.test(rest)) {
      const block = [];
      while (i + 1 < stream.length) {
        const next = stream[i + 1];
        if (next.trim() !== '' && next[0] !== ' ' && next[0] !== '\t') break;
        block.push(next);
        i += 1;
      }
      while (block.length > 0 && block[block.length - 1].trim() === '') block.pop();
      let indent = -1;
      for (const l of block) {
        if (l.trim() === '') continue;
        const n = l.length - l.trimStart().length;
        if (indent < 0 || n < indent) indent = n;
      }
      const cut = block.map((l) => (indent > 0 && l.length >= indent ? l.slice(indent) : l.trim()));
      const sep = rest.startsWith('>') ? ' ' : '\n';
      value = cut.join(sep);
      if (!rest.endsWith('-') && value !== '' && sep === '\n') value += '\n';
    } else {
      value = unquote(rest);
    }
    if (key === 'version') feed.version = value;
    else if (key === 'product') feed.product = value;
    else if (key === 'path') feed.path = value;
    else if (key === 'sha512') feed.sha512 = value;
    else if (key === 'releaseDate') feed.releaseDate = value;
    else if (key === 'releaseNotes') feed.releaseNotes = value;
  }

  if (feed.version === '') fail('feed has no version');
  return feed;
}

// --------------------------------------------------------------------------
// package-windows — the release assets of a Windows x64 candidate
// --------------------------------------------------------------------------
/** A file mygo leaves beside the app is a package of it, not part of it. */
function packagingArtifact(name) {
  for (const suf of ['.deb', '.tar.gz', '.zip', '.blockmap', '.dmg', '.rpm', '.AppImage', '.sha256', 'SHA256SUMS']) {
    if (name.endsWith(suf)) return true;
  }
  return (
    name === 'PKGBUILD' || name === '.SRCINFO' || name === 'install.sh' || name === 'install.ps1' || name.includes('-setup-')
  );
}

/** Every file of the packaged app, relative, '/' separated, sorted. */
function listAppFiles(dir) {
  const out = [];
  const walk = (rel) => {
    const at = rel === '' ? dir : path.join(dir, rel);
    for (const e of fs.readdirSync(at, { withFileTypes: true })) {
      const child = rel === '' ? e.name : `${rel}/${e.name}`;
      if (e.isDirectory()) walk(child);
      else out.push(child);
    }
  };
  walk('');
  return out.filter((rel) => !packagingArtifact(path.posix.basename(rel))).sort((a, b) => a.localeCompare(b));
}

/**
 * The completeness gate. The packaged app must be an Alma that starts — the
 * desktop app, the bundled Node runtime, the server bundle and its workers,
 * the runtime node_modules, the web UI, the Go server, the Alma Screen service
 * and the VERSION stamp — and it must already carry the fork's own
 * app-update.yml. Anything missing is refused here, before a zip exists.
 */
function verifyAppDir(appDir, { version, feedUrl, publicKey, product }) {
  const problems = [];
  if (!fs.existsSync(appDir) || !fs.statSync(appDir).isDirectory()) {
    fail(`${appDir} is not a directory: package-windows zips the app cmd/almapack built`);
  }
  for (const f of APP_REQUIRED_FILES) {
    const p = path.join(appDir, f.path);
    if (!fs.existsSync(p) || fs.statSync(p).isDirectory() || fs.statSync(p).size === 0) {
      problems.push(`${f.path} is missing (${f.label})`);
    }
  }
  for (const d of APP_REQUIRED_DIRS) {
    const p = path.join(appDir, d.path);
    if (!fs.existsSync(p) || !fs.statSync(p).isDirectory() || fs.readdirSync(p).length === 0) {
      problems.push(`${d.path}/ is missing or empty (${d.label})`);
    }
  }
  for (const g of APP_REQUIRED_GLOBS) {
    const p = path.join(appDir, g.dir);
    const names = fs.existsSync(p) ? fs.readdirSync(p).filter((n) => g.match.test(n)) : [];
    if (names.length === 0) problems.push(`${g.dir}/ holds no worker bundle (${g.label})`);
  }
  // The VERSION stamp cmd/almapack writes (stage.go): which version was built
  // and for which platform, so a stale or foreign tree is caught.
  const versionFile = path.join(appDir, 'alma-server', 'VERSION');
  if (fs.existsSync(versionFile)) {
    const text = fs.readFileSync(versionFile, 'utf8');
    if (!text.includes(`alma-server ${version}`)) {
      problems.push(`alma-server/VERSION does not name alma-server ${version}: ${JSON.stringify(text.split('\n')[0])}`);
    }
    if (!/platform windows\/amd64/.test(text)) problems.push('alma-server/VERSION is not a windows/amd64 build');
    if (!/\bnode v\d/.test(text)) problems.push('alma-server/VERSION names no bundled Node');
  }
  // app-update.yml: the packager wrote it from the same flags this step was
  // given. Anything else — a missing one, or one that still names the official
  // feed — is an app that would update from upstream.
  const cfgFile = path.join(appDir, APP_UPDATE_YML);
  if (fs.existsSync(cfgFile)) {
    const cfg = parseAppUpdateYaml(fs.readFileSync(cfgFile, 'utf8'));
    checkForkConfig(cfg, problems);
    if (cfg.product !== product) {
      problems.push(`${APP_UPDATE_YML}: product is ${JSON.stringify(cfg.product)}, want ${product}`);
    }
    if (cfg.channel !== FEED_CHANNEL) {
      problems.push(`${APP_UPDATE_YML}: channel is ${JSON.stringify(cfg.channel)}, want ${FEED_CHANNEL}`);
    }
    if (feedUrl && cfg.url !== feedUrl) {
      problems.push(`${APP_UPDATE_YML}: url is ${JSON.stringify(cfg.url)}, the feed base is ${JSON.stringify(feedUrl)}`);
    }
    if (publicKey && cfg.publicKey !== publicKey.text) {
      problems.push(`${APP_UPDATE_YML}: publicKey is not the pinned key (${PUBKEY_ENV})`);
    }
  }
  if (problems.length > 0) {
    for (const p of problems) log(`  [FAIL] ${p}`);
    fail(`the packaged app in ${appDir} is not a complete Alma build:\n - ${problems.join('\n - ')}`);
  }
  ok(
    `${APP_REQUIRED_FILES.length} required file(s), ${APP_REQUIRED_DIRS.length} dir(s) and the worker ` +
      'bundles are present',
  );
  ok(`alma-server/VERSION names alma-server ${version} on windows/amd64`);
  ok(`${APP_UPDATE_YML}: source ${FEED_SOURCE}, product ${product}, pinned publicKey`);
  return { files: listAppFiles(appDir).length };
}

function packageWindows(argv) {
  const o = parseArgs(argv);
  if (typeof o.version !== 'string') fail('package-windows needs --version <version>');
  const version = o.version.replace(/^v/, '');
  if (!/^[0-9A-Za-z][0-9A-Za-z._-]*$/.test(version)) {
    fail(`--version ${JSON.stringify(o.version)} is not a version string a file name can carry`);
  }
  if (typeof o.app !== 'string') {
    fail(
      'package-windows needs --app <dir>: the packaged app cmd/almapack built (Alma.exe beside ' +
        'app-update.yml and alma-server/). A bundle of loose build outputs is not an update.',
    );
  }
  const appDir = path.resolve(o.app);
  const outDir = path.resolve(typeof o.out === 'string' ? o.out : 'dist-release');
  const feedUrl = checkFeedBaseUrl(o['feed-url']);
  const publicKey = parsePublicKey(o['public-key'], '--public-key');
  const product = typeof o.product === 'string' ? o.product : FEED_PRODUCT;
  if (product !== FEED_PRODUCT) {
    fail(`--product ${JSON.stringify(product)}: this fork publishes product ${FEED_PRODUCT} only`);
  }
  const channel = typeof o.channel === 'string' ? o.channel : FEED_CHANNEL;
  if (channel !== FEED_CHANNEL) {
    fail(
      `--channel ${JSON.stringify(channel)} would name the feed ${channel}.yml; this workflow only ` +
        `publishes the Windows x64 zip on the "${FEED_CHANNEL}" channel (${FEED_NAME})`,
    );
  }

  group('Package Windows x64 release assets · zip + latest.yml');

  verifyAppDir(appDir, { version, feedUrl, publicKey, product });

  // One top-level Alma/ (soleEntry), the app's own files, nothing else: the
  // zip is what the updater unpacks over an installed copy.
  const entries = [];
  const dirs = new Set([`${ZIP_TOP}/`]);
  const payloadSeen = new Set();
  for (const rel of listAppFiles(appDir)) {
    const buf = fs.readFileSync(path.join(appDir, rel));
    const parts = rel.split('/');
    for (let i = 1; i < parts.length; i += 1) dirs.add(`${ZIP_TOP}/${parts.slice(0, i).join('/')}/`);
    entries.push({ name: `${ZIP_TOP}/${rel}`, data: buf, dir: false });
    payloadSeen.add(rel);
  }
  if (!payloadSeen.has(ZIP_TOP_EXE)) {
    fail(
      `the app holds no ${ZIP_TOP_EXE} at its top level; the native updater checks that the unpacked ` +
        `update is the same app (nupdate verifyApp) and refuses one without it`,
    );
  }
  if (!payloadSeen.has(APP_UPDATE_YML)) {
    fail(`the app holds no ${APP_UPDATE_YML}; the updater would report the build as not packaged`);
  }

  // Directories first (sorted), then files: the same tree always zips to the
  // same bytes.
  const dirEntries = [...dirs]
    .sort()
    .map((name) => ({ name, data: null, dir: true }));
  const zipBuf = Buffer.concat(zipChunks([...dirEntries, ...entries]));

  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { recursive: true });
  const name = artifactName(version);
  const zipPath = path.join(outDir, name);
  fs.writeFileSync(zipPath, zipBuf);

  const size = zipBuf.length;
  const sha512 = sha512Base64(zipBuf);
  const feed = {
    version,
    product: FEED_PRODUCT,
    files: [{ url: name, sha512, size }],
    path: name,
    sha512,
    releaseDate: new Date().toISOString(),
    releaseNotes: typeof o['release-notes'] === 'string' ? fs.readFileSync(o['release-notes'], 'utf8') : '',
  };
  const feedPath = path.join(outDir, FEED_NAME);
  fs.writeFileSync(feedPath, marshalFeed(feed), 'utf8');

  // The release folder's own checksums. Kept apart from the candidate's
  // SHA256SUMS.txt: that one describes the review bundle, this one the assets.
  const sums = [
    `${sha256File(zipPath)}  ${name}`,
    `${sha256File(feedPath)}  ${FEED_NAME}`,
  ];
  fs.writeFileSync(path.join(outDir, 'SHA256SUMS.txt'), `${sums.join('\n')}\n`, 'utf8');

  ok(`${name} (${size} bytes, sha512 ${sha512.slice(0, 16)}…, ${entries.length} file(s) under ${ZIP_TOP}/)`);
  ok(`${FEED_NAME} (version ${version}, product ${FEED_PRODUCT}, 1 file)`);
  ok('SHA256SUMS.txt (2 entries)');
  log(`  release dir : ${outDir}`);
  log('  installed   : NO — these are draft Release assets, nothing is installed from here');

  const feedSha256 = sha256File(feedPath);
  writeOutputs(o['github-output'], {
    release_dir: outDir,
    feed_name: FEED_NAME,
    feed_sha256: feedSha256,
    asset_name: name,
    asset_sha256: sha256File(zipPath),
    asset_size: size,
    asset_sha512: sha512,
  });
  return { ok: true, outDir, asset: name, size, sha512, feed: FEED_NAME, feedSha256, files: entries.length };
}

// --------------------------------------------------------------------------
// verify-feed — read a release folder the way the native updater does
// --------------------------------------------------------------------------
function verifyFeed(argv) {
  const o = parseArgs(argv);
  const dir = path.resolve(typeof o.dir === 'string' ? o.dir : 'dist-release');
  const feedName = typeof o.feed === 'string' ? o.feed : FEED_NAME;
  const publicKey = parsePublicKey(o['public-key'] ?? process.env[PUBKEY_ENV], '--public-key');
  const feedUrl = typeof o['feed-url'] === 'string' ? checkFeedBaseUrl(o['feed-url']) : '';
  const unsignedOk = o['unsigned-ok'] === true;

  group(`Verify release feed · ${feedName} vs the staged assets`);

  const problems = [];
  if (feedName !== FEED_NAME) {
    problems.push(`feed is ${feedName}, the Windows x64 channel's feed is ${FEED_NAME}`);
  }
  if (path.basename(feedName) !== feedName) problems.push(`feed name ${feedName} is not a bare file name`);

  const feedPath = path.join(dir, feedName);
  if (!fs.existsSync(feedPath)) {
    fail(`${feedPath} does not exist — a feed that is not staged cannot be published`);
  }
  const text = fs.readFileSync(feedPath, 'utf8');
  if (Buffer.byteLength(text) > 1 << 20) {
    problems.push(`${feedName} is larger than the 1 MiB the updater reads of a feed`);
  }

  let feed;
  try {
    feed = parseFeed(text);
  } catch (err) {
    fail(`${feedName} is not a feed the updater can read: ${err.message}`);
  }

  if (feed.product !== FEED_PRODUCT) {
    problems.push(`product is ${JSON.stringify(feed.product)}, a native feed must say ${FEED_PRODUCT}`);
  }
  if (typeof o.version === 'string') {
    const want = o.version.replace(/^v/, '');
    if (feed.version !== want) problems.push(`version is ${feed.version}, expected ${want}`);
  }
  if (feed.files.length === 0) problems.push('files: lists nothing');

  let zipEntry = null;
  const sums = [];
  for (const f of feed.files) {
    if (f.url === '' || path.basename(f.url) !== f.url || f.url.includes('\\') || f.url === '.' || f.url === '..') {
      problems.push(`files entry ${JSON.stringify(f.url)} is not a file of this folder`);
      continue;
    }
    const file = path.join(dir, f.url);
    if (!fs.existsSync(file)) {
      problems.push(`${f.url} is advertised by ${feedName} but not staged in ${dir}`);
      continue;
    }
    const buf = fs.readFileSync(file);
    const sum = sha512Base64(buf);
    if (f.size < 0) problems.push(`${f.url}: feed has no size`);
    else if (f.size !== buf.length) problems.push(`${f.url} is ${buf.length} bytes, the feed says ${f.size}`);
    if (f.sha512 === '') problems.push(`${f.url}: feed has no sha512`);
    else if (f.sha512 !== sum) problems.push(`${f.url}: sha512 differs from the feed's`);
    if (!/^[A-Za-z0-9+/]{86}==$/.test(f.sha512)) {
      problems.push(`${f.url}: sha512 is not a base64-encoded SHA-512 digest`);
    }
    // fork.go: the signature over the raw SHA-512 digest is what decides
    // whether these bytes install — not the host, not TLS, not the redirects.
    const digest = crypto.createHash('sha512').update(buf).digest();
    const sigProblem = verifyDigest(publicKey.keyObject, digest, f.signature);
    if (sigProblem === 'carries no signature' && unsignedOk) {
      note(`${f.url}: no signature yet (--unsigned-ok: a candidate, not a release)`);
    } else if (sigProblem !== '') {
      problems.push(`${f.url}: ${sigProblem}`);
    } else {
      ok(`${f.url}: signature verifies with the pinned public key`);
    }
    sums.push({ ...f, bytes: buf.length });
    if (f.url.toLowerCase().endsWith('-win-x64.zip')) zipEntry = f;
  }

  if (feed.path !== '' && !feed.files.some((f) => f.url === feed.path)) {
    problems.push(`path ${feed.path} is not among files:`);
  }
  if (feed.path !== '' && feed.sha512 !== '') {
    const listed = feed.files.find((f) => f.url === feed.path);
    if (listed && listed.sha512 !== feed.sha512) problems.push(`top-level sha512 differs from files[] ${feed.path}`);
  }
  if (feed.releaseDate !== '' && Number.isNaN(Date.parse(feed.releaseDate))) {
    problems.push(`releaseDate ${JSON.stringify(feed.releaseDate)} is not a date`);
  }

  // nupdate.PickFile for windows/amd64: the one entry named …-win-x64.zip,
  // which is what the updater downloads and what verifyApp then checks.
  const wanted = artifactName(feed.version);
  if (zipEntry === null) {
    problems.push(`no ${wanted} in files: — the updater looks for a *-win-x64.zip`);
  } else if (zipEntry.url !== wanted) {
    problems.push(`files lists ${zipEntry.url}, the Windows x64 artifact name is ${wanted}`);
  }

  let zipNames = [];
  let exeSeen = false;
  if (zipEntry !== null && fs.existsSync(path.join(dir, zipEntry.url))) {
    // The zip's shape as the updater unpacks it: soleEntry requires exactly
    // one top-level directory and verifyApp requires the app's own
    // executable inside it.
    zipNames = zipEntryNames(path.join(dir, zipEntry.url));
    for (const n of zipNames) {
      if (!n.startsWith(`${ZIP_TOP}/`)) {
        problems.push(`zip entry ${JSON.stringify(n)} is outside the single top-level ${ZIP_TOP}/ directory`);
        continue;
      }
      if (n === `${ZIP_TOP}/${ZIP_TOP_EXE}`) exeSeen = true;
    }
    if (zipNames.length === 0) problems.push(`${zipEntry.url} holds no entries`);
    if (!exeSeen) problems.push(`${zipEntry.url} has no ${ZIP_TOP}/${ZIP_TOP_EXE}; verifyApp refuses such an update`);

    // The update must be a complete Alma, not just an executable: the runtime,
    // the VERSION stamp and the desktop service are what make it start.
    const present = new Set(zipNames);
    for (const f of APP_REQUIRED_FILES) {
      if (!present.has(`${ZIP_TOP}/${f.path}`)) {
        problems.push(`${zipEntry.url} has no ${ZIP_TOP}/${f.path} (${f.label})`);
      }
    }
    for (const d of APP_REQUIRED_DIRS) {
      if (![...present].some((n) => n.startsWith(`${ZIP_TOP}/${d.path}/`))) {
        problems.push(`${zipEntry.url} has no ${ZIP_TOP}/${d.path}/ (${d.label})`);
      }
    }
    for (const g of APP_REQUIRED_GLOBS) {
      const prefix = `${ZIP_TOP}/${g.dir}/`;
      const hit = [...present].some((n) => {
        if (!n.startsWith(prefix)) return false;
        const rest = n.slice(prefix.length);
        return !rest.includes('/') && g.match.test(rest);
      });
      if (!hit) problems.push(`${zipEntry.url} has no ${ZIP_TOP}/${g.dir}/*.worker.js (${g.label})`);
    }
    // The app-update.yml inside the zip is the one the installed app reads: it
    // must name this feed, this product and this key.
    if (present.has(`${ZIP_TOP}/${APP_UPDATE_YML}`)) {
      const cfg = parseAppUpdateYaml(readZipEntry(path.join(dir, zipEntry.url), `${ZIP_TOP}/${APP_UPDATE_YML}`));
      checkForkConfig(cfg, problems);
      if (cfg.product !== feed.product) {
        problems.push(`${APP_UPDATE_YML}: product is ${JSON.stringify(cfg.product)}, the feed says ${JSON.stringify(feed.product)}`);
      }
      if (feedUrl && cfg.url !== feedUrl) {
        problems.push(`${APP_UPDATE_YML}: url is ${JSON.stringify(cfg.url)}, the feed base is ${JSON.stringify(feedUrl)}`);
      }
      if (cfg.publicKey !== publicKey.text) problems.push(`${APP_UPDATE_YML}: publicKey is not the pinned key`);
    }
  }

  if (problems.length > 0) {
    for (const p of problems) log(`  [FAIL] ${p}`);
    fail(`verify-feed: ${problems.length} problem(s) in ${feedName}\n - ${problems.join('\n - ')}`);
  }

  ok(`${feedName}: version ${feed.version}, product ${feed.product}, ${feed.files.length} file(s)`);
  for (const s of sums) {
    ok(`${s.url}: ${s.bytes} bytes, sha512 ${s.sha512.slice(0, 16)}… — size and digest match the feed`);
  }
  ok(
    `${zipEntry.url}: one top-level ${ZIP_TOP}/ directory, ${zipNames.length} entr(y/ies), ` +
      `${ZIP_TOP}/${ZIP_TOP_EXE} present`,
  );

  const feedSha256 = sha256File(feedPath);
  writeOutputs(o['github-output'], {
    verified_feed: feedName,
    verified_feed_version: feed.version,
    verified_asset: zipEntry.url,
    verified_feed_sha256: feedSha256,
  });
  return { ok: true, feed: feedName, version: feed.version, asset: zipEntry.url, entries: zipNames.length };
}

// --------------------------------------------------------------------------
// verify-app — the completeness gate on its own
// --------------------------------------------------------------------------
function verifyApp(argv) {
  const o = parseArgs(argv);
  if (typeof o.app !== 'string') fail('verify-app needs --app <packaged app dir>');
  if (typeof o.version !== 'string') fail('verify-app needs --version <version>');
  const appDir = path.resolve(o.app);
  const version = o.version.replace(/^v/, '');
  const feedUrl = typeof o['feed-url'] === 'string' ? checkFeedBaseUrl(o['feed-url']) : '';
  const publicKey = parsePublicKey(o['public-key'] ?? process.env[PUBKEY_ENV], '--public-key');

  group(`Verify the packaged app · ${path.basename(appDir)}`);
  const r = verifyAppDir(appDir, { version, feedUrl, publicKey, product: FEED_PRODUCT });
  ok(`${r.files} file(s) will go into ${ZIP_TOP}/`);
  writeOutputs(o['github-output'], { app_files: r.files, app_version: version });
  return { ok: true, app: appDir, version, files: r.files };
}

// --------------------------------------------------------------------------
// sign-feed — the Ed25519 signature over the zip's raw SHA-512 digest
//
// Runs in its own protected job: the key is read from the environment, used
// in-process and never printed, never written to disk, and the folder is
// scanned afterwards to prove it. The key that signs must be the key the build
// pinned — an installed app refuses a signature it cannot verify.
// --------------------------------------------------------------------------
function signFeed(argv) {
  const o = parseArgs(argv);
  const dir = path.resolve(typeof o.dir === 'string' ? o.dir : 'dist-release');
  const feedName = typeof o.feed === 'string' ? o.feed : FEED_NAME;
  const keyEnv = typeof o['key-env'] === 'string' ? o['key-env'] : SIGN_KEY_ENV;
  const key = readSigningKey(keyEnv);
  const pinned = parsePublicKey(o['public-key'] ?? process.env[PUBKEY_ENV], '--public-key');

  group(`Sign the release asset · ${feedName}`);

  if (!key.publicRaw.equals(pinned.raw)) {
    fail(
      `$${keyEnv} does not match the pinned public key: the app would refuse every update signed ` +
        'with this key. Fix the secret or the variable — not the workflow.',
    );
  }
  ok(`the signing key matches the pinned public key (${pinned.text.slice(0, 12)}…)`);

  const feedPath = path.join(dir, feedName);
  if (!fs.existsSync(feedPath)) fail(`${feedPath} does not exist — nothing to sign`);
  const feed = parseFeed(fs.readFileSync(feedPath, 'utf8'));
  if (feed.product !== FEED_PRODUCT) {
    fail(`${feedName} says product ${JSON.stringify(feed.product)}; this fork publishes ${FEED_PRODUCT}`);
  }
  const zip = feed.files.find((f) => f.url.toLowerCase().endsWith('-win-x64.zip'));
  if (!zip) fail(`${feedName} lists no *-win-x64.zip to sign`);
  const zipPath = path.join(dir, zip.url);
  if (!fs.existsSync(zipPath)) fail(`${zip.url} is advertised by ${feedName} but not staged in ${dir}`);

  const buf = fs.readFileSync(zipPath);
  const digest = crypto.createHash('sha512').update(buf).digest();
  if (zip.sha512 !== digest.toString('base64')) {
    fail(`${zip.url}: the feed's sha512 is not this file's — sign what is published, not what was described`);
  }
  if (zip.size !== buf.length) fail(`${zip.url}: the feed's size is ${zip.size}, the file is ${buf.length} bytes`);

  const signature = signDigest(key.keyObject, digest);
  const selfCheck = verifyDigest(pinned.keyObject, digest, signature);
  if (selfCheck !== '') fail(`the signature just made does not verify: ${selfCheck}`);
  zip.signature = signature;
  fs.writeFileSync(feedPath, marshalFeed(feed), 'utf8');

  // Nothing that could be the key may end up in the folder. The signature is
  // public; the seed is not, and must never be persisted anywhere.
  const secrets = [
    key.raw.toString('base64'),
    key.seed.toString('base64'),
    key.raw.toString('hex'),
    key.seed.toString('hex'),
  ];
  const leaked = [];
  for (const name of fs.readdirSync(dir)) {
    const p = path.join(dir, name);
    if (!fs.statSync(p).isFile()) continue;
    const text = fs.readFileSync(p, 'utf8');
    for (const s of secrets) {
      if (s.length >= 32 && text.includes(s)) {
        leaked.push(name);
        break;
      }
    }
  }
  if (leaked.length > 0) fail(`the private key was written into ${leaked.join(', ')}; refusing to continue`);

  const sums = [];
  for (const name of fs
    .readdirSync(dir)
    .filter((n) => n !== 'SHA256SUMS.txt' && fs.statSync(path.join(dir, n)).isFile())
    .sort()) {
    sums.push(`${sha256File(path.join(dir, name))}  ${name}`);
  }
  fs.writeFileSync(path.join(dir, 'SHA256SUMS.txt'), `${sums.join('\n')}\n`, 'utf8');

  ok(`${zip.url}: sha512 ${digest.toString('base64').slice(0, 16)}… signed`);
  ok(`${feedName}: files[].signature written (base64, 64 bytes, over the raw SHA-512 digest)`);
  ok('the private key is in no file of the release folder');
  writeOutputs(o['github-output'], {
    signed: 'true',
    signature,
    public_key: pinned.text,
    signed_asset: zip.url,
  });
  return { ok: true, feed: feedName, asset: zip.url, signature, publicKey: pinned.text };
}

// --------------------------------------------------------------------------
// Release versions — what a published release tag means
//
// Fork release tags look like v0.4.3124-onebot.6 (older drafts used
// 0.4.3124-onebot.6-on-v0.4.3124): X.Y.Z is the official baseline and
// -onebot.N the fork release number. Two releases are ordered by (X, Y, Z, N)
// numerically, so 0.4.3124-onebot.6 > 0.4.3123-onebot.6 and .7 > .6.
// --------------------------------------------------------------------------
function releaseVersionKey(text) {
  const t = String(text ?? '').trim().replace(/^v/, '');
  const m = /^(\d+)\.(\d+)\.(\d+)(?:-onebot\.(\d+))?(?:-on-v\d+\.\d+\.\d+)?$/.exec(t);
  if (!m) return null;
  return {
    raw: `${m[1]}.${m[2]}.${m[3]}${m[4] === undefined ? '' : `-onebot.${m[4]}`}`,
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    n: m[4] === undefined ? -1 : Number(m[4]),
  };
}

function compareReleaseVersions(a, b) {
  for (const k of ['major', 'minor', 'patch', 'n']) {
    if (a[k] !== b[k]) return a[k] < b[k] ? -1 : 1;
  }
  return 0;
}

function readReleaseList(file) {
  if (!file || !fs.existsSync(file)) {
    fail(`${file ?? 'releases.json'} is missing: pass the output of \`gh release list --json tagName,isDraft,isPrerelease\``);
  }
  let list;
  try {
    list = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (err) {
    fail(`${file} is not the JSON array \`gh release list --json\` writes: ${err.message}`);
  }
  if (!Array.isArray(list)) fail(`${file} is not a JSON array of releases`);
  return list;
}

// --------------------------------------------------------------------------
// verify-stable — the gate before a stable release is published
//
//   * anti-rollback: a published (non-draft) release with a HIGHER version
//     than --version exists -> fail; the latest feed is never moved backwards.
//   * same version: a published release whose version equals --version ->
//     already_published=true (the publish step is skipped: one version, one
//     release, never published twice).
//   * otherwise already_published=false: the caller may publish as latest.
// Drafts never count as published.
// --------------------------------------------------------------------------
function verifyStable(argv) {
  const o = parseArgs(argv);
  const want = typeof o.version === 'string' ? o.version.replace(/^v/, '') : '';
  const tag = typeof o.tag === 'string' ? o.tag : '';
  if (want === '') fail('verify-stable needs --version <version>');
  const cand = releaseVersionKey(want);
  if (!cand || !/^\d+\.\d+\.\d+-onebot\.\d+$/.test(want)) {
    fail(`--version ${JSON.stringify(want)} is not a fork version (X.Y.Z-onebot.N)`);
  }
  if (tag !== '' && releaseVersionKey(tag) === null) {
    fail(`--tag ${JSON.stringify(tag)} is not a fork release tag`);
  }
  const list = readReleaseList(path.resolve(typeof o.releases === 'string' ? o.releases : 'releases.json'));

  group('Stable publish gate · anti-rollback + same-version');
  const higher = [];
  const same = [];
  let newest = null;
  for (const r of list) {
    if (!r || r.isDraft === true) continue; // drafts are not published
    const v = releaseVersionKey(r.tagName);
    if (v === null) continue;
    const cmp = compareReleaseVersions(v, cand);
    if (cmp > 0) higher.push(String(r.tagName));
    else if (cmp === 0) same.push(String(r.tagName));
    if (newest === null || compareReleaseVersions(v, newest) > 0) newest = v;
  }

  if (higher.length > 0) {
    fail(
      `anti-rollback: published release ${higher.join(', ')} is newer than ${want}; refusing to publish an older version as latest`,
    );
  }
  const already = same.length > 0;
  if (already) {
    ok(`version ${want} is already published (${same.join(', ')}); nothing to publish again`);
  } else {
    ok(`version ${want} is newer than every published release (${newest ? newest.raw : 'none'}); may be published as latest`);
  }
  writeOutputs(o['github-output'], {
    already_published: already ? 'true' : 'false',
    latest_published_version: newest ? newest.raw : '',
  });
  return { ok: true, version: want, alreadyPublished: already, newestPublished: newest?.raw ?? '' };
}

// --------------------------------------------------------------------------
// refuse-published — a published release is never overwritten
// --------------------------------------------------------------------------
function refusePublished(argv) {
  const o = parseArgs(argv);
  const tag = typeof o.tag === 'string' ? o.tag : '';
  const version = typeof o.version === 'string' ? o.version.replace(/^v/, '') : '';
  if (tag === '' && version === '') fail('refuse-published needs --tag <tag> (or --version)');
  const file = path.resolve(typeof o.releases === 'string' ? o.releases : 'releases.json');
  if (!fs.existsSync(file)) {
    fail(`${file} is missing: pass the output of \`gh release list --json tagName,isDraft\``);
  }
  let list;
  try {
    list = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (err) {
    fail(`${file} is not the JSON array \`gh release list --json tagName,isDraft\` writes: ${err.message}`);
  }
  if (!Array.isArray(list)) fail(`${file} is not a JSON array of releases`);

  group('Refuse to overwrite a published release');
  const names = new Set([tag, version].filter(Boolean));
  // A release for the same VERSION counts under any tag spelling
  // (v0.4.3124-onebot.6, 0.4.3124-onebot.6, ...-on-v0.4.3124).
  const want = releaseVersionKey(version !== '' ? version : tag);
  const sameVersion = (r) => {
    if (want === null) return false;
    const v = releaseVersionKey(r.tagName);
    return v !== null && compareReleaseVersions(v, want) === 0;
  };
  const matching = list.filter((r) => r && (names.has(String(r.tagName ?? '')) || sameVersion(r)));
  const published = matching.filter((r) => r.isDraft !== true);
  const drafts = matching.filter((r) => r.isDraft === true);
  if (published.length > 0) {
    fail(
      `release ${published.map((r) => r.tagName).join(', ')} is already PUBLISHED. This workflow only ` +
        'creates or refreshes a draft: bump the fork release number in the patch series (patch 0003 ' +
        'and .github/onebot/series-manifest.json) and push it, then run again.',
    );
  }
  if (drafts.length > 0) ok(`release ${drafts[0].tagName} exists and is still a draft — refreshing it`);
  else ok(`no release named ${[...names].join(' or ')} exists yet`);
  return { ok: true, tag, version, published: 0, drafts: drafts.length };
}

/** One entry's bytes out of a zip, via its central directory. */
function readZipEntry(zipFile, name) {
  const buf = fs.readFileSync(zipFile);
  let eocdAt = -1;
  const floor = Math.max(0, buf.length - 0x10000 - 22);
  for (let i = buf.length - 22; i >= floor; i -= 1) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocdAt = i;
      break;
    }
  }
  if (eocdAt < 0) fail(`${zipFile} has no zip end-of-central-directory record`);
  const count = buf.readUInt16LE(eocdAt + 10);
  let p = buf.readUInt32LE(eocdAt + 16);
  for (let i = 0; i < count; i += 1) {
    if (buf.readUInt32LE(p) !== 0x02014b50) fail(`${zipFile}: bad central directory entry ${i}`);
    const method = buf.readUInt16LE(p + 10);
    const compSize = buf.readUInt32LE(p + 20);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const localAt = buf.readUInt32LE(p + 42);
    const entryName = buf.subarray(p + 46, p + 46 + nameLen).toString('utf8');
    if (entryName === name) {
      const localNameLen = buf.readUInt16LE(localAt + 26);
      const localExtraLen = buf.readUInt16LE(localAt + 28);
      const dataAt = localAt + 30 + localNameLen + localExtraLen;
      const body = buf.subarray(dataAt, dataAt + compSize);
      return method === 0 ? body : zlib.inflateRawSync(body);
    }
    p += 46 + nameLen + extraLen + commentLen;
  }
  fail(`${zipFile} has no entry ${name}`);
}

// --------------------------------------------------------------------------
// main
// --------------------------------------------------------------------------
function main() {
  const argv = process.argv.slice(2);
  const sub = argv[0];
  const rest = argv.slice(1);
  if (!sub || sub === '--help' || sub === 'help' || rest.includes('--help')) {
    process.stdout.write(USAGE);
    return 0;
  }
  const handlers = {
    'verify-series': verifySeries,
    'verify-anchors': verifyAnchors,
    'assert-gotest': assertGotest,
    stage,
    'verify-app': verifyApp,
    'package-windows': packageWindows,
    'sign-feed': signFeed,
    'verify-feed': verifyFeed,
    'verify-stable': verifyStable,
    'refuse-published': refusePublished,
  };
  const handler = handlers[sub];
  if (!handler) {
    process.stderr.write(`unknown subcommand: ${sub}\n\n${USAGE}`);
    return 2;
  }
  const wantsJson = rest.includes('--json');
  const result = handler(rest);
  if (wantsJson) process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  return 0;
}

try {
  process.exitCode = main();
} catch (err) {
  if (err?.expected) {
    process.stderr.write(`\n::error::${String(err.message).split('\n').join('\n::error::')}\n`);
  } else {
    process.stderr.write(`release.mjs failed: ${err?.stack ?? err}\n`);
  }
  process.exitCode = 1;
}
