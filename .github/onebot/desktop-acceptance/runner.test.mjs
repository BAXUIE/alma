// Unit tests for the desktop-acceptance runner's pure helpers.
// Run: node --test .github/onebot/desktop-acceptance/runner.test.mjs

import assert from 'node:assert/strict';
import test from 'node:test';
import {
  GATES,
  INSTALLED_VERSION,
  compareVersions,
  evaluateGate,
  evaluateLive,
  parseArgs,
  parseGoTestOutput,
  parseLatestFeed,
  versionParts,
} from './runner.mjs';

test('every gate has a unique id and a positive minimum', () => {
  const ids = GATES.map((g) => g.id);
  assert.equal(new Set(ids).size, ids.length);
  for (const g of GATES) {
    assert.ok(g.id && g.package.startsWith('./internal/') && g.run.startsWith('^'));
    assert.ok(g.minTests > 0);
  }
  // The acceptance overlay tests are gated on both packages, and the
  // existing regression gates are part of the run.
  assert.ok(ids.includes('nupdate-fork'));
  assert.ok(ids.includes('nupdate-accept'));
  assert.ok(ids.includes('app-accept'));
  assert.ok(ids.includes('app-button'));
});

test('parseArgs accepts known flags and rejects unknown ones', () => {
  const a = parseArgs(['--repo', '.', '--tree-dir', 'x', '--live', '--reuse-tree', '--json', 'out.json']);
  assert.equal(a.repo, '.');
  assert.equal(a['tree-dir'], 'x');
  assert.equal(a.live, true);
  assert.equal(a['reuse-tree'], true);
  assert.equal(a.json, 'out.json');
  assert.throws(() => parseArgs(['--bogus', '1']), /unknown option/);
  assert.throws(() => parseArgs(['--repo']), /needs a value/);
});

test('parseGoTestOutput reads top-level results and counts subtests', () => {
  const out = [
    '=== RUN   TestForkCheckRefusesOfficialFeed',
    '--- PASS: TestForkCheckRefusesOfficialFeed (0.00s)',
    '=== RUN   TestDesktopAcceptRefusesOfficialTamperedDowngrade',
    '--- PASS: TestDesktopAcceptRefusesOfficialTamperedDowngrade (0.03s)',
    '    --- PASS: TestDesktopAcceptRefusesOfficialTamperedDowngrade/official_feed_url_refused_at_load (0.01s)',
    '    --- FAIL: TestDesktopAcceptRefusesOfficialTamperedDowngrade/tampered (0.01s)',
    '--- SKIP: TestSomeOther (0.00s)',
    '--- FAIL: TestBroken (0.01s)',
    'PASS',
    '',
  ].join('\n');
  const p = parseGoTestOutput(out);
  assert.deepEqual(p.passed, ['TestForkCheckRefusesOfficialFeed', 'TestDesktopAcceptRefusesOfficialTamperedDowngrade']);
  assert.deepEqual(p.failed, ['TestBroken']);
  assert.deepEqual(p.skipped, ['TestSomeOther']);
  assert.equal(p.subtests.pass, 1);
  assert.equal(p.subtests.fail, 1);
});

test('evaluateGate is green only when exit 0, nothing failed and min tests passed', () => {
  const def = { id: 'x', package: './internal/x/', run: '^TestX', what: 'w', minTests: 2 };
  const two = '--- PASS: TestXOne (0.00s)\n--- PASS: TestXTwo (0.00s)\nPASS\n';
  assert.equal(evaluateGate(def, 0, two, '').ok, true);
  // too few listed tests
  assert.equal(evaluateGate(def, 0, '--- PASS: TestXOne (0.00s)\nPASS\n', '').ok, false);
  // a failure anywhere poisons the gate even with exit 0
  assert.equal(evaluateGate(def, 0, `${two}    --- FAIL: TestXOne/sub (0.00s)\n`, '').ok, false);
  assert.equal(evaluateGate(def, 1, two, 'boom').ok, false);
  // a skipped test is not a pass
  assert.equal(evaluateGate(def, 0, '--- SKIP: TestXOne (0.00s)\n--- PASS: TestXTwo (0.00s)\n', '').ok, false);
});

test('versionParts / compareVersions order Alma release versions', () => {
  assert.deepEqual(versionParts('0.4.3154-onebot.6'), [0, 4, 3154, 6]);
  assert.deepEqual(versionParts('0.4.3124'), [0, 4, 3124, null]);
  assert.equal(compareVersions('0.4.3154-onebot.6', INSTALLED_VERSION), 1);
  assert.equal(compareVersions(INSTALLED_VERSION, INSTALLED_VERSION), 0);
  assert.equal(compareVersions('0.4.3124-onebot.6', '0.4.3124-onebot.7'), -1);
  assert.equal(compareVersions('0.4.3154', '0.4.3154-onebot.1'), -1);
  assert.equal(compareVersions('nope', INSTALLED_VERSION), null);
  // the installed build is the one the switch put on the machine
  assert.equal(INSTALLED_VERSION, '0.4.3124-onebot.6');
});

test('parseLatestFeed reads version / product / signature presence', () => {
  const text = [
    'version: 0.4.3154-onebot.6',
    'product: alma-native-onebot',
    'files:',
    '  - url: alma-0.4.3154-onebot.6-win-x64.zip',
    '    sha512: abc',
    '    size: 310577819',
    '    signature: c2ln',
    'path: alma-0.4.3154-onebot.6-win-x64.zip',
    'sha512: abc',
    '',
  ].join('\n');
  const f = parseLatestFeed(text);
  assert.equal(f.version, '0.4.3154-onebot.6');
  assert.equal(f.product, 'alma-native-onebot');
  assert.equal(f.fileUrl, 'alma-0.4.3154-onebot.6-win-x64.zip');
  assert.equal(f.hasSignature, true);
  assert.equal(f.hasSha512, true);
});

test('evaluateLive: a fork-signed feed newer than 3124 passes; official or old fails', () => {
  const good = 'version: 0.4.3154-onebot.6\nproduct: alma-native-onebot\nfiles:\n  - url: a.zip\n    sha512: x\n    signature: y\n';
  const g = evaluateLive(good, 200, '0.4.3154-onebot.6');
  assert.equal(g.ok, true);
  assert.equal(g.isForkFeed, true);
  assert.equal(g.isOneBotChannelRelease, true);
  assert.equal(g.newerThanInstalled3124, true);
  assert.equal(g.equalsTreeVersion, true);

  const official = good.replace('alma-native-onebot', 'alma-native');
  assert.equal(evaluateLive(official, 200, '').ok, false);

  const older = good.replace('0.4.3154-onebot.6', '0.4.3124-onebot.6');
  assert.equal(evaluateLive(older, 200, '').ok, false, 'same as installed is not an update');

  const unsigned = 'version: 0.4.3154-onebot.6\nproduct: alma-native-onebot\nfiles:\n  - url: a.zip\n    sha512: x\n';
  assert.equal(evaluateLive(unsigned, 200, '').ok, false);

  assert.equal(evaluateLive(good, 404, '').ok, false);
});
