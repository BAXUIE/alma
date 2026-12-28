# Desktop-side acceptance · native OneBot updater

A runner and an overlay of Go tests that accept the fork's **desktop** update
path the way a Windows GitHub runner can call it. It does not touch the
patch series, the workflows or any installed Alma.

```
.github/onebot/desktop-acceptance/
├── runner.mjs        # CLI entry: materialize series tree → overlay → go test → report
├── runner.test.mjs   # node --test unit tests for the runner helpers
├── overlay/          # Go test files copied into the materialized tree (not shipped)
│   └── desktop-native/internal/{nupdate,app}/desktop_acceptance_test.go
└── README.md
```

## Call it

On a GitHub Windows runner (workflow wiring is #70's; this runner replaces
nothing in `.github/workflows/`):

```sh
node .github/onebot/desktop-acceptance/runner.mjs --repo . --json desktop-acceptance.json --live
```

Locally, reusing a tree already materialized by `release.mjs verify-series`:

```sh
export GOTOOLCHAIN=local
node .github/onebot/desktop-acceptance/runner.mjs \
  --repo . --tree-dir ../desktop-accept-tree --reuse-tree \
  --go <path-to-go> --json ../desktop-accept-result.json --live
```

Options: `--repo`, `--tree-dir`, `--reuse-tree`, `--keep-tree`, `--go`,
`--only <ids>`, `--live`, `--json <file>`, `--help`. Exit code 0 = all gates
green; 1 = something failed; 2 = bad options.

The JSON report (`schema: alma-desktop-acceptance/1`) carries `ok`, the
materialized `tree` (`sha` from `.onebot-tree`, `version` from
`package.json`), the `gates` (each with `id`, `ok`, `listed`, `failed`,
`skipped`, `subtests`, `exitCode`, `minTests`), the `live` probe and the
`overlay` files applied. #70 can assert on `ok` or on single gates.

## What it runs

1. `release.mjs verify-series` materializes the tree from
   `.github/onebot/patches` (the exact tree the release workflow builds).
2. `overlay/**` is copied into the tree — the two `desktop_acceptance_test.go`
   files are compiled only in this tree and never enter the patch series.
3. `go test` gates:
   - `nupdate-fork` — existing `TestFork*` (11 tests) in `internal/nupdate`
   - `nupdate-accept` — `TestDesktopAccept*` in `internal/nupdate`
   - `app-accept` — `TestDesktopAccept*` in `internal/app`
   - `app-button` — existing `TestOneBotOriginalButton`,
     `TestPkgCheckReportsRefusedFeedConfig`,
     `TestPkgRelaunchRefusesRefusedFeedConfig`
4. `--live` reads `https://github.com/BAXUIE/alma/releases/latest/download/latest.yml`
   (~500 bytes, read-only) and reports whether it is a signed
   `alma-native-onebot` feed newer than the installed `0.4.3124-onebot.6`.
   No artifact is downloaded or verified in the live probe.

## What the acceptance covers

Baseline: a machine running **0.4.3124-onebot.6** (the build the switch
installed). The tree under test must have a newer `-onebot.N` version
(`0.4.3142-onebot.6` at the time of writing).

| Check | Where |
|---|---|
| New signed fork feed discovered from 3124 (`Updater.Check`; `pkgCheck` via `pkgNative`) | `TestDesktopAcceptFrom3124ToNewSignedFeed`, `TestDesktopAcceptAppCheckFrom3124` |
| Signature verifies with the pinned Ed25519 key; feed sha512/size match the artifact | same |
| Download matches the feed sha512 and `verifyArtifact` passes | `TestDesktopAcceptFrom3124ToNewSignedFeed` |
| Official feed refused: `updates.alma.now` URL at load; `alma-native` product at check; `checkOwnFeed` guard; refused config → no fallback, no relaunch | `TestDesktopAcceptRefusesOfficialTamperedDowngrade`, `TestDesktopAcceptAppRefusesOfficialFeed` |
| Tampered: unsigned feed refused before download; wrong signing key → `ErrUnsigned`; flipped artifact bytes → sha512 mismatch | `TestDesktopAcceptRefusesOfficialTamperedDowngrade` |
| Downgrade / same version → `ErrNoUpdate`; non-`-onebot.N` version refused | `TestDesktopAcceptRefusesOfficialTamperedDowngrade` |
| Normal quit does not silently install: helper gate only installs on a normal quit; OneBot build never arms auto restart / relaunch / relaunch-to-install | `TestDesktopAcceptQuitGate`, `TestDesktopAcceptOwnDesktopNoAutomaticInstall` |
| The native "Check for updates" button stays and queries the fork feed | existing `TestOneBotOriginalButton` (gate `app-button`) |

## Boundaries — what this is NOT

- **Simulated, not real-machine.** The acceptance tests generate an Ed25519
  key pair in the test and serve a signed feed from a local `httptest`
  server (`http://127.0.0.1`). They prove the rules against those bytes and
  the real production code paths, not that the published release installs on
  a real Windows machine. A green run must never be reported as a real
  install/update.
- **No install is performed.** `Update.Install` is not called (it would start
  the PowerShell swap helper); only `Check`, `download`, `verifyArtifact`
  and the pure helper-gate logic are exercised. The real end-to-end install
  (`Start-Process`/swap/relaunch) remains a separate, manual or packaged run.
- **`--live` is a read-only shape check of latest.yml** — it does not
  download the 300 MB artifact or verify its signature against the real
  pinned key.
- The acceptance overlay is not part of `.github/onebot/patches`, not in
  `series-manifest.json`, and no workflow wires this runner in yet.
