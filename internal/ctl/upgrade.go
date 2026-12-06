package ctl

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/sleek-inc/lxc-ui/internal/release"
)

const (
	maxBinary = 96 << 20
	maxSmall  = 4 << 20
	kitAsset  = "lxc-ui-kit.tar.gz"
)

// validTag accepts exactly vMAJOR.MINOR.PATCH. The tag ends up in a URL.
func validTag(s string) bool {
	if len(s) < 6 || len(s) > 20 || s[0] != 'v' {
		return false
	}
	parts := strings.Split(s[1:], ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 5 || (len(p) > 1 && p[0] == '0') {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	return true
}

func (e *Env) fetch(ctx context.Context, url string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "lxc-uictl")
	resp, err := e.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s is larger than expected", url)
	}
	return b, nil
}

// latestTag names the newest release: the release site's "latest" file
// holds its tag on one line. The site is GitHub Pages, which does hybrid
// ML-KEM key exchange; github.com and its API do not, so they are not asked.
func (e *Env) latestTag(ctx context.Context) (string, error) {
	b, err := e.fetch(ctx, e.LatestURL, 64)
	if err != nil {
		return "", fmt.Errorf("cannot find the latest release: %v. Name the release instead: lxc-uictl upgrade --to vX.Y.Z", err)
	}
	tag := strings.TrimSuffix(string(b), "\n")
	if !validTag(tag) {
		return "", fmt.Errorf("cannot find the latest release: %s names no release tag. Name the release instead: lxc-uictl upgrade --to vX.Y.Z", e.LatestURL)
	}
	return tag, nil
}

// downloaded is one downloaded and fully verified release.
type downloaded struct {
	tag         string
	manifest    Manifest
	manifestRaw []byte
	app, ctl    []byte
	files       map[string][]byte // "kit/…" and "deploy/…" by manifest name
}

// unpackKit reads the kit archive in memory. Every entry must be a plain
// file that the manifest lists with a matching SHA-256; anything else in the
// archive refuses the whole release.
func unpackKit(tgz []byte, m Manifest) (map[string][]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(tgz))
	if err != nil {
		return nil, fmt.Errorf("%s: %v", kitAsset, err)
	}
	out := map[string][]byte{}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %v", kitAsset, err)
		}
		name := strings.TrimPrefix(h.Name, "./")
		if h.Typeflag == tar.TypeDir {
			continue
		}
		if h.Typeflag != tar.TypeReg || filepath.Clean(name) != name || strings.HasPrefix(name, "/") || strings.Contains(name, "..") ||
			!(strings.HasPrefix(name, "kit/") || strings.HasPrefix(name, "deploy/")) {
			return nil, fmt.Errorf("%s holds an entry it must not: %q", kitAsset, h.Name)
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxSmall+1))
		if err != nil || len(data) > maxSmall {
			return nil, fmt.Errorf("%s: %s is unreadable or too large", kitAsset, name)
		}
		if err := m.Check(name, data); err != nil {
			return nil, err
		}
		out[name] = data
	}
	for _, name := range append(m.Prefixed("kit/"), m.Prefixed("deploy/")...) {
		if _, ok := out[name]; !ok {
			return nil, fmt.Errorf("%s lacks %s, which the manifest lists", kitAsset, name)
		}
	}
	return out, nil
}

// download fetches a release, checks the signatures on its manifest, and
// checks every byte of it against that manifest before anything is written
// to disk.
func (e *Env) download(ctx context.Context, tag string) (*downloaded, error) {
	base := e.ReleaseBase + "/" + tag + "/"
	raw, err := e.fetch(ctx, base+release.SumsName, maxSmall)
	if err != nil {
		return nil, err
	}
	// The manifest counts for nothing until both of its signatures verify
	// under a trusted release key, and it names this tag. With a root built
	// in, the trusted keys are those of the newest root-signed keyring.
	mldsaSig, err := e.fetch(ctx, base+release.MLDSASigName, 64<<10)
	if err != nil {
		return nil, fmt.Errorf("release %s has no ML-DSA signature (releases before v0.3.0 are unsigned; install those with their own installer): %w", tag, err)
	}
	edSig, err := e.fetch(ctx, base+release.EdSigName, 64<<10)
	if err != nil {
		return nil, fmt.Errorf("release %s has no Ed25519 signature: %w", tag, err)
	}
	keys, err := e.releaseKeys()
	if err != nil {
		return nil, err
	}
	if err := release.Verify(keys, tag, raw, mldsaSig, edSig); err != nil {
		return nil, fmt.Errorf("release %s: %w", tag, err)
	}
	m, err := ParseManifest(raw)
	if err != nil {
		return nil, fmt.Errorf("release %s: %w", tag, err)
	}
	r := &downloaded{tag: tag, manifest: m, manifestRaw: raw}
	for name, dst := range map[string]*[]byte{"lxc-ui_linux_" + e.Arch: &r.app, "lxc-uictl_linux_" + e.Arch: &r.ctl} {
		b, err := e.fetch(ctx, base+name, maxBinary)
		if err != nil {
			return nil, err
		}
		if err := m.Check(name, b); err != nil {
			return nil, fmt.Errorf("release %s: %w", tag, err)
		}
		*dst = b
	}
	tgz, err := e.fetch(ctx, base+kitAsset, maxSmall)
	if err != nil {
		return nil, err
	}
	if err := m.Check(kitAsset, tgz); err != nil {
		return nil, fmt.Errorf("release %s: %w", tag, err)
	}
	if r.files, err = unpackKit(tgz, m); err != nil {
		return nil, fmt.Errorf("release %s: %w", tag, err)
	}
	return r, nil
}

func (e *Env) installedTag() string {
	b, err := os.ReadFile(e.P(pathRelease))
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(b))
}

// upgrade replaces the two binaries and the kit with a verified release,
// restarts the web app, runs verify, and puts everything back if any check
// fails. Containers keep running throughout.
func (e *Env) upgrade(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	checkOnly := fs.Bool("check", false, "")
	to := fs.String("to", "", "")
	if extra, err := parse(fs, args); err != nil || extra != "" {
		return usagef("upgrade takes --check and --to vX.Y.Z")
	}
	tag := *to
	if tag == "" {
		var err error
		if tag, err = e.latestTag(ctx); err != nil {
			return err
		}
	}
	if !validTag(tag) {
		return usagef("%q is not a release tag like v0.1.1", tag)
	}
	installed := e.installedTag()
	rel, err := e.download(ctx, tag)
	if err != nil {
		return fmt.Errorf("%w. Nothing was changed", err)
	}
	e.printf("installed  %s\n", installed)
	e.printf("%-10s %s\n", map[bool]string{true: "latest", false: "target"}[*to == ""], tag)
	e.printf("signed     ML-DSA-87 and Ed25519 signatures on the manifest verified\n")
	e.printf("sha256     %s  matches release manifest\n", short(rel.manifest["lxc-ui_linux_"+e.Arch]))
	if *checkOnly {
		if tag == installed {
			e.printf("This machine already runs %s.\n", tag)
		}
		return nil
	}
	if tag == installed {
		e.printf("This machine already runs %s. Nothing was changed.\n", tag)
		return nil
	}
	return e.logged("upgrade "+installed+" -> "+tag, e.apply(ctx, rel))
}

func (e *Env) apply(ctx context.Context, rel *downloaded) error {
	// The unit files and the firewall are the installer's. A release that
	// changes them is installed by the installer, which can reload systemd.
	old, err := e.manifest()
	if err != nil {
		return fmt.Errorf("cannot read the installed release manifest: %w. Nothing was changed", err)
	}
	for _, name := range rel.manifest.Prefixed("deploy/") {
		if old[name] != rel.manifest[name] {
			return fmt.Errorf("release %s changes %s, which lxc-uictl does not replace. Re-run the installer pinned to %s instead. Nothing was changed", rel.tag, name, rel.tag)
		}
	}
	host, err := e.Host()
	if err != nil {
		return fmt.Errorf("%w. Nothing was changed", err)
	}
	// What already fails is not the new release's doing, and must not roll
	// it back. Only a check that passes now and fails after the upgrade does.
	before := e.Verify(ctx)
	failingBefore := map[string]bool{}
	for _, r := range before.Results {
		if !r.OK {
			failingBefore[r.Name] = true
		}
	}
	if passed, failed := before.Counts(); failed > 0 {
		e.step("note", fmt.Sprintf("verify before the upgrade: %d passed, %d failed; those %d are not held against %s", passed, failed, failed, rel.tag))
	}
	type target struct {
		path string
		data []byte
		mode os.FileMode
	}
	targets := []target{
		{pathApp, rel.app, 0o755}, {pathCtl, rel.ctl, 0o755},
		{pathManifest, rel.manifestRaw, 0o644}, {pathRelease, []byte(rel.tag + "\n"), 0o644},
	}
	for _, name := range rel.manifest.Prefixed("kit/") {
		relPath := strings.TrimPrefix(name, "kit/")
		targets = append(targets, target{pathKitSource + "/" + relPath, rel.files[name], 0o644})
		targets = append(targets, target{filepath.Join(host.KitDir, relPath), rel.files[name], 0o644})
	}
	// Remember everything that is about to be replaced.
	type saved struct {
		data    []byte
		existed bool
		mode    os.FileMode
		uid     int
		gid     int
	}
	saves := map[string]saved{}
	for _, t := range targets {
		s := saved{mode: t.mode, uid: -1, gid: -1}
		if fi, err := os.Stat(e.P(t.path)); err == nil {
			if s.data, err = os.ReadFile(e.P(t.path)); err != nil {
				return fmt.Errorf("%w. Nothing was changed", err)
			}
			s.existed, s.mode = true, fi.Mode().Perm()
			if e.Root == "" || e.Root == "/" {
				s.uid, s.gid, _ = owner(fi)
			}
		}
		saves[t.path] = s
	}
	restore := func() error {
		var errs []error
		for path, s := range saves {
			if !s.existed {
				os.Remove(e.P(path))
				continue
			}
			if err := writeFile(e.P(path), s.data, s.mode, s.uid, s.gid); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}
	for _, keep := range []string{pathApp, pathCtl} {
		if s := saves[keep]; s.existed {
			if err := writeFile(e.P(keep+".prev"), s.data, s.mode, s.uid, s.gid); err != nil {
				return fmt.Errorf("%w. Nothing was changed", err)
			}
		}
	}
	for _, t := range targets {
		s := saves[t.path]
		if err := writeFile(e.P(t.path), t.data, t.mode, s.uid, s.gid); err != nil {
			rerr := restore()
			return errors.Join(fmt.Errorf("could not write %s: %w. The previous files were put back", t.path, err), rerr)
		}
	}
	e.step("ok", "binaries replaced, previous kept as lxc-ui.prev and lxc-uictl.prev")
	e.step("ok", "Claude Code kit updated")

	rollback := func(why string) error {
		e.step("FAIL", why)
		if err := restore(); err != nil {
			return fmt.Errorf("%s, and the rollback failed too: %w. Re-run the installer pinned to the previous release", why, err)
		}
		if err := e.restartApp(ctx); err != nil {
			return fmt.Errorf("%s. The previous files were put back but the app did not restart: %w", why, err)
		}
		e.step("ok", "rolled back to the previous release and restarted")
		return fmt.Errorf("upgrade to %s was rolled back: %s", rel.tag, why)
	}
	if err := e.restartApp(ctx); err != nil {
		return rollback("the new web app did not start: " + err.Error())
	}
	e.step("ok", "service restarted")

	rep := e.Verify(ctx)
	e.saveReport(rep)
	var broke, still []string
	for _, r := range rep.Results {
		switch {
		case r.OK:
		case failingBefore[r.Name]:
			still = append(still, r.Name)
		default:
			broke = append(broke, r.Name)
		}
	}
	passed, failed := rep.Counts()
	if len(broke) > 0 {
		rep.Print(e)
		return rollback(fmt.Sprintf("verification failed after the upgrade (%d passed, %d failed; newly failing: %s)", passed, failed, strings.Join(broke, "; ")))
	}
	e.step("ok", fmt.Sprintf("verify: %d passed, %d failed", passed, failed))
	if len(still) > 0 {
		rep.Print(e)
		e.step("todo", fmt.Sprintf("%d check(s) failed before the upgrade and still fail: %s. Fix them, then run: sudo lxc-uictl verify", len(still), strings.Join(still, "; ")))
	}
	return nil
}
