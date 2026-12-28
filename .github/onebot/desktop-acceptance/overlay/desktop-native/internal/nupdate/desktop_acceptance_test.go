package nupdate

// Desktop-side acceptance overlay, injected by
// .github/onebot/desktop-acceptance/runner.mjs into the materialized onebot
// tree (it is not part of the patch series and never shipped).
//
// It walks the acceptance scenario from the machine that runs
// 0.4.3124-onebot.6: a newer signed fork feed is discovered, the signature
// checks out against the pinned key, the downloaded bytes match the feed's
// sha512; the official feed, tampered artifacts and downgrades are refused;
// the install-on-quit gate installs only on a normal quit.

import (
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// acceptanceInstalledVersion is the build the switch put on the machine
// (0.4.3124-onebot.6); the tree under test must be newer than it.
const acceptanceInstalledVersion = "0.4.3124-onebot.6"

func acceptanceTreeVersion(t *testing.T) string {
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
	if !onebotVersion.MatchString(pkg.Version) {
		t.Fatalf("package.json version %q is not a -onebot.<n> release", pkg.Version)
	}
	return pkg.Version
}

// A machine on 0.4.3124-onebot.6 reads a newer signed fork feed: the update
// is discovered, its signature verifies with the pinned key, and the
// downloaded bytes are the artifact the feed's sha512 and size describe.
func TestDesktopAcceptFrom3124ToNewSignedFeed(t *testing.T) {
	newVersion := acceptanceTreeVersion(t)
	if Compare(newVersion, acceptanceInstalledVersion) <= 0 {
		t.Fatalf("tree version %s is not newer than the installed %s", newVersion, acceptanceInstalledVersion)
	}
	target, exe := fakeApp(t, t.TempDir(), acceptanceInstalledVersion)
	next, _ := fakeApp(t, t.TempDir(), newVersion)
	artifact := zipDir(t, next)
	pub, priv := testKey(t)
	ff := newForkFeed(t, newVersion, ForkProduct, artifact, func(d []byte) string { return SignDigest(priv, d) })
	u := &Updater{Config: forkTestConfig(ff, target, exe, acceptanceInstalledVersion, pub)}

	up, err := u.Check(context.Background())
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if up.Version != newVersion {
		t.Fatalf("offered %q, want %q", up.Version, newVersion)
	}
	if strings.TrimSpace(up.File.Signature) == "" {
		t.Fatal("the offered update carries no signature")
	}
	sum := sha512.Sum512(artifact)
	if err := VerifyDigest(pub, sum[:], up.File.Signature); err != nil {
		t.Fatalf("the feed signature does not verify with the pinned key: %v", err)
	}
	if want := base64.StdEncoding.EncodeToString(sum[:]); up.File.SHA512 != want {
		t.Fatalf("feed sha512 %q, want %q", up.File.SHA512, want)
	}
	if up.File.Size != int64(len(artifact)) {
		t.Fatalf("feed size %d, want %d", up.File.Size, len(artifact))
	}
	feedName := FeedName(DefaultChannel, runtime.GOOS, runtime.GOARCH)
	if ff.hits["/feeds/"+feedName] != 1 {
		t.Fatalf("feed fetched %d times, want 1 (%v)", ff.hits["/feeds/"+feedName], ff.hits)
	}

	dst := filepath.Join(t.TempDir(), "update.zip")
	if err := u.download(context.Background(), up, dst, nil); err != nil {
		t.Fatalf("download of the signed update: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if sha512.Sum512(got) != sum {
		t.Fatal("downloaded bytes do not match the feed sha512")
	}
	if err := up.verifyArtifact(dst); err != nil {
		t.Fatalf("verifyArtifact: %v", err)
	}
}

// The official feed, a tampered artifact and a downgrade are refused from
// the same 3124 baseline.
func TestDesktopAcceptRefusesOfficialTamperedDowngrade(t *testing.T) {
	newVersion := acceptanceTreeVersion(t)
	target, exe := fakeApp(t, t.TempDir(), acceptanceInstalledVersion)
	next, _ := fakeApp(t, t.TempDir(), newVersion)
	artifact := zipDir(t, next)
	pub, priv := testKey(t)
	_, otherPriv := testKey(t)

	t.Run("official feed url refused at load", func(t *testing.T) {
		key := base64.StdEncoding.EncodeToString(pub)
		res, exe2 := forkResources(t, forkConfigText("https://updates.alma.now/", ForkProduct, key))
		if _, err := Load(res, exe2, acceptanceInstalledVersion); !errors.Is(err, ErrFeedConfig) {
			t.Fatalf("official url: %v, want %v", err, ErrFeedConfig)
		}
	})

	t.Run("official product feed refused at check", func(t *testing.T) {
		ff := newForkFeed(t, newVersion, Product, artifact, func(d []byte) string { return SignDigest(priv, d) })
		u := &Updater{Config: forkTestConfig(ff, target, exe, acceptanceInstalledVersion, pub)}
		_, err := u.Check(context.Background())
		if err == nil || !strings.Contains(err.Error(), ForkProduct) {
			t.Fatalf("official feed offered to a fork build: %v", err)
		}
	})

	t.Run("unsigned feed refused before download", func(t *testing.T) {
		ff := newForkFeed(t, newVersion, ForkProduct, artifact, nil)
		u := &Updater{Config: forkTestConfig(ff, target, exe, acceptanceInstalledVersion, pub)}
		if _, err := u.Check(context.Background()); !errors.Is(err, ErrUnsigned) {
			t.Fatalf("unsigned feed: %v, want %v", err, ErrUnsigned)
		}
	})

	t.Run("wrong signing key refused at download", func(t *testing.T) {
		ff := newForkFeed(t, newVersion, ForkProduct, artifact, func(d []byte) string { return SignDigest(otherPriv, d) })
		u := &Updater{Config: forkTestConfig(ff, target, exe, acceptanceInstalledVersion, pub)}
		up, err := u.Check(context.Background())
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		dst := filepath.Join(t.TempDir(), "update.zip")
		if err := u.download(context.Background(), up, dst, nil); !errors.Is(err, ErrUnsigned) {
			t.Fatalf("download: %v, want %v", err, ErrUnsigned)
		}
		if err := up.verifyArtifact(dst); !errors.Is(err, ErrUnsigned) {
			t.Fatalf("verifyArtifact: %v, want %v", err, ErrUnsigned)
		}
	})

	t.Run("tampered artifact bytes refused at download", func(t *testing.T) {
		ff := newForkFeed(t, newVersion, ForkProduct, artifact, func(d []byte) string { return SignDigest(priv, d) })
		bad := append([]byte(nil), artifact...)
		bad[len(bad)/2] ^= 0xff
		ff.zip = bad // the feed still describes the original sha512 + signature
		u := &Updater{Config: forkTestConfig(ff, target, exe, acceptanceInstalledVersion, pub)}
		up, err := u.Check(context.Background())
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		dst := filepath.Join(t.TempDir(), "update.zip")
		if err := u.download(context.Background(), up, dst, nil); err == nil {
			t.Fatal("tampered artifact downloaded")
		} else if !strings.Contains(err.Error(), "sha512 mismatch") {
			t.Fatalf("tampered artifact: %v, want a sha512 mismatch", err)
		}
	})

	t.Run("downgrade and same version offer nothing", func(t *testing.T) {
		for _, v := range []string{acceptanceInstalledVersion, "0.4.3000-onebot.6"} {
			ff := newForkFeed(t, v, ForkProduct, artifact, func(d []byte) string { return SignDigest(priv, d) })
			u := &Updater{Config: forkTestConfig(ff, target, exe, acceptanceInstalledVersion, pub)}
			if _, err := u.Check(context.Background()); !errors.Is(err, ErrNoUpdate) {
				t.Fatalf("feed %s: %v, want %v", v, err, ErrNoUpdate)
			}
		}
	})

	t.Run("non-onebot version refused", func(t *testing.T) {
		ff := newForkFeed(t, "0.9.0", ForkProduct, artifact, func(d []byte) string { return SignDigest(priv, d) })
		u := &Updater{Config: forkTestConfig(ff, target, exe, acceptanceInstalledVersion, pub)}
		if _, err := u.Check(context.Background()); err == nil || !strings.Contains(err.Error(), "non-channel") {
			t.Fatalf("non-onebot feed version: %v", err)
		}
	})
}

// The install-on-quit gate: a staged update never installs without a normal
// quit on Windows/Linux; only a normal quit (or an explicit relaunch) arms it.
func TestDesktopAcceptQuitGate(t *testing.T) {
	if install, reopen := Ge1OnExit(true, false, false); install || reopen {
		t.Fatalf("crash/exit without quit: install=%v reopen=%v", install, reopen)
	}
	if install, reopen := Ge1OnExit(true, true, false); !install || reopen {
		t.Fatalf("normal quit: install=%v reopen=%v", install, reopen)
	}
	if install, reopen := Ge1OnExit(true, false, true); !install || !reopen {
		t.Fatalf("explicit relaunch: install=%v reopen=%v", install, reopen)
	}
	if !Ge1InstallOnQuitOnly("windows") || !Ge1InstallOnQuitOnly("linux") || Ge1InstallOnQuitOnly("darwin") {
		t.Fatal("Ge1InstallOnQuitOnly platform rule changed")
	}
}
