package app

// Desktop-side acceptance overlay, injected by
// .github/onebot/desktop-acceptance/runner.mjs into the materialized onebot
// tree (it is not part of the patch series and never shipped).
//
// It covers the desktop adapter around the native updater from the build the
// switch installed (0.4.3124-onebot.6): the About page's check discovers the
// newer signed fork feed through pkgCheck, the fork feed guard refuses the
// official feed and a refused config never falls back, and an OneBot build
// (ownDesktop) never arms an automatic restart, relaunch or silent install.
// The native "Check for updates" button itself is covered by the existing
// TestOneBotOriginalButton, which this runner also runs.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/egoist/mygo"
	"github.com/yetone/alma/desktop-native/internal/nupdate"
)

const accInstalledVersion = "0.4.3124-onebot.6"

func accKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func accTreeVersion(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "package.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pkg struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(b, &pkg); err != nil {
		t.Fatalf("package.json: %v", err)
	}
	if !strings.Contains(pkg.Version, "-onebot.") {
		t.Fatalf("package.json version %q is not a -onebot.<n> release", pkg.Version)
	}
	return pkg.Version
}

// The About page's check, run by a machine on 0.4.3124-onebot.6, asks the
// signed fork feed for a newer build: pkgCheck returns it, the first request
// goes to the feed, and nothing else is consulted.
func TestDesktopAcceptAppCheckFrom3124(t *testing.T) {
	newVersion := accTreeVersion(t)
	if newVersion == accInstalledVersion {
		t.Skip("tree version equals the installed 3124 build; nothing newer to discover")
	}
	old := mygo.App.Version()
	mygo.App.SetVersion(accInstalledVersion)
	defer mygo.App.SetVersion(old)
	t.Setenv(isoUpdEnv, "")
	if isoUpdConfigured() {
		t.Fatal("isolated updater selected")
	}
	pkgNativeUpdater() // settle the once, as TestOneBotOriginalButton does
	prevNative, prevErr, prevUpd := pkgNative, pkgFeedErr, aboutUpd
	defer func() { pkgNative, pkgFeedErr, aboutUpd = prevNative, prevErr, prevUpd }()

	pub, priv := accKeyPair(t)
	artifact := []byte("alma-desktop-acceptance-artifact")
	sum := sha512.Sum512(artifact)
	name := nupdate.ArtifactName(newVersion, runtime.GOOS, runtime.GOARCH, "zip")
	feedName := nupdate.FeedName(nupdate.DefaultChannel, runtime.GOOS, runtime.GOARCH)
	feed := (&nupdate.Feed{
		Version: newVersion,
		Product: nupdate.ForkProduct,
		Files: []nupdate.File{{
			URL:       name,
			SHA512:    base64.StdEncoding.EncodeToString(sum[:]),
			Size:      int64(len(artifact)),
			Signature: nupdate.SignDigest(priv, sum[:]),
		}},
		Path:         name,
		SHA512:       base64.StdEncoding.EncodeToString(sum[:]),
		ReleaseDate:  "2026-12-28T00:00:00.000Z",
		ReleaseNotes: "- acceptance\n",
	}).Marshal()

	var mu sync.Mutex
	var hits []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/feeds/" + feedName:
			w.Write(feed)
		case "/feeds/" + name:
			w.Write(artifact)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	target := filepath.Join(t.TempDir(), "Alma")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(target, "Alma.exe")
	if err := os.WriteFile(exe, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	c := &nupdate.Config{
		URL:       srv.URL + "/feeds/",
		Channel:   nupdate.DefaultChannel,
		Product:   nupdate.ForkProduct,
		Version:   accInstalledVersion,
		GOOS:      runtime.GOOS,
		GOARCH:    runtime.GOARCH,
		Target:    target,
		Exe:       exe,
		Source:    nupdate.SourceFork,
		PublicKey: pub,
	}
	pkgNative = &nupdate.Updater{Config: c}
	pkgFeedErr = nil
	aboutUpd = aboutUpdate{}
	if !pkgUpdatesEnabled() {
		t.Fatal("pkgUpdatesEnabled reported updates disabled")
	}
	up, err := pkgCheck(context.Background())
	if err != nil || up == nil {
		t.Fatalf("pkgCheck: up=%v err=%v", up, err)
	}
	if up.Version != newVersion || up.native == nil || up.iso != nil || up.mg != nil {
		t.Fatalf("pkgCheck offered %+v, want the native update %s", up, newVersion)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(hits) == 0 || hits[0] != "/feeds/"+feedName {
		t.Fatalf("requests %v, want the feed /feeds/%s first", hits, feedName)
	}
}

// The fork feed guard refuses the official feed, another repository and a
// non-latest channel; a refused config never falls back to another updater
// and never reaches the official relaunch path.
func TestDesktopAcceptAppRefusesOfficialFeed(t *testing.T) {
	pub, _ := accKeyPair(t)
	good := nupdate.Config{
		Source:    nupdate.SourceFork,
		Product:   nupdate.ForkProduct,
		Channel:   nupdate.DefaultChannel,
		URL:       "https://github.com/BAXUIE/alma/releases/latest/download",
		PublicKey: pub,
	}
	for name, mut := range map[string]func(c *nupdate.Config){
		"official url":       func(c *nupdate.Config) { c.URL = "https://updates.alma.now/" },
		"official product":   func(c *nupdate.Config) { c.Product = nupdate.Product },
		"other repository":   func(c *nupdate.Config) { c.URL = "https://github.com/someone/else/releases/latest/download" },
		"non-latest channel": func(c *nupdate.Config) { c.Channel = "beta" },
		"upstream source":    func(c *nupdate.Config) { c.Source = nupdate.SourceUpstream },
	} {
		c := good
		mut(&c)
		if err := checkOwnFeed(&c); !errors.Is(err, nupdate.ErrFeedConfig) {
			t.Fatalf("%s: checkOwnFeed = %v, want %v", name, err, nupdate.ErrFeedConfig)
		}
	}

	t.Setenv(isoUpdEnv, "")
	prevNative, prevErr := pkgNative, pkgFeedErr
	defer func() { pkgNative, pkgFeedErr = prevNative, prevErr }()
	pkgNative = nil
	pkgFeedErr = nupdate.ErrFeedConfig
	if pkgUpdatesEnabled() {
		t.Fatal("a refused feed config reported updates enabled")
	}
	if up, err := pkgCheck(context.Background()); up != nil || !errors.Is(err, nupdate.ErrFeedConfig) {
		t.Fatalf("pkgCheck: up=%v err=%v, want the refused feed config", up, err)
	}
	prevApp := pkgRelaunchApp
	defer func() { pkgRelaunchApp = prevApp }()
	relaunched := 0
	pkgRelaunchApp = func() { relaunched++ }
	pkgRelaunch()
	if relaunched != 0 {
		t.Fatal("pkgRelaunch reached mygo.App.Relaunch with a refused feed config")
	}
}

// An OneBot build (ownDesktop) never arms an automatic restart or a relaunch
// to install by itself: the user's confirmation stays the only way.
func TestDesktopAcceptOwnDesktopNoAutomaticInstall(t *testing.T) {
	old := mygo.App.Version()
	mygo.App.SetVersion(accInstalledVersion)
	defer mygo.App.SetVersion(old)
	if !ownDesktop() {
		t.Fatal("0.4.3124-onebot.6 is not recognised as an OneBot build")
	}
	prevUpd := aboutUpd
	defer func() { aboutUpd = prevUpd }()
	aboutUpd = aboutUpdate{status: "update-downloaded", version: accTreeVersion(t), restarting: true}

	a := New()
	a.settingsTree = map[string]any{"general": map[string]any{"autoRestartUpdates": true, "autoDownloadUpdates": true}}
	if a.updOnBgDownloaded() {
		t.Fatal("a background download armed an automatic restart on an OneBot build")
	}
	prevRelaunch := updRelaunch
	defer func() { updRelaunch = prevRelaunch }()
	relaunched := 0
	updRelaunch = func() { relaunched++ }
	a.updMaybeRestart()
	if relaunched != 0 {
		t.Fatal("updMaybeRestart relaunched on an OneBot build")
	}

	prevNative, prevErr := pkgNative, pkgFeedErr
	defer func() { pkgNative, pkgFeedErr = prevNative, prevErr }()
	pkgNative, pkgFeedErr = nil, nil
	prevApp := pkgRelaunchApp
	defer func() { pkgRelaunchApp = prevApp }()
	relaunchApp := 0
	pkgRelaunchApp = func() { relaunchApp++ }
	pkgRelaunch()
	if relaunchApp != 0 {
		t.Fatal("pkgRelaunch reached mygo.App.Relaunch with nothing staged")
	}
}
