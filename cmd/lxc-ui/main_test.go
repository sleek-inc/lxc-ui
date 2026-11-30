package main

import (
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/config"
)

func writeConfig(t *testing.T, dir string) string {
	t.Helper()
	f := config.Defaults()
	f.Hostname, f.TeamDomain, f.Audience = "lxc.example.com", "team.cloudflareaccess.com", "4f1c9a00000000000000000000000000aud"
	f.TenantsMap, f.TenantsDir = filepath.Join(dir, "tenants.map"), filepath.Join(dir, "tenants")
	f.AuditLog, f.IncusServerCert = filepath.Join(dir, "audit.log"), filepath.Join(dir, "server.crt")
	p := filepath.Join(dir, "config.json")
	if err := os.WriteFile(p, f.Marshal(), 0o640); err != nil {
		t.Fatal(err)
	}
	return p
}

// The real binary's wiring, on a real unix socket: with no token it answers
// 403 and nothing else.
func TestRunServesOnAUnixSocketAndFailsClosed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("lxc-ui refuses to run as root")
	}
	dir := t.TempDir()
	sock := filepath.Join(dir, "http.sock")
	ctx, cancel := context.WithCancel(context.Background())
	var logs bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{"-config", writeConfig(t, dir), "-socket", sock}, log.New(&logs, "", 0))
	}()

	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	var resp *http.Response
	var err error
	for i := 0; i < 100; i++ {
		if resp, err = client.Get("http://lxc-ui/p/alice/instances"); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("socket never answered: %v\n%s", err, logs.String())
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 || !strings.HasPrefix(string(body), "403 Forbidden") {
		t.Fatalf("no token = %d %q", resp.StatusCode, body)
	}
	for _, p := range []string{"/", "/static/app.css", "/healthz", "/metrics", "/debug/pprof/"} {
		req, _ := http.NewRequest("GET", "http://lxc-ui"+p, nil)
		req.Header.Set("Cf-Access-Authenticated-User-Email", "alice@example.com")
		r, err := client.Do(req)
		if err != nil || r.StatusCode != 403 {
			t.Errorf("%s = %v, %v; want 403", p, r, err)
		}
		if r != nil {
			r.Body.Close()
		}
	}
	if fi, err := os.Stat(sock); err != nil || fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o660 {
		t.Errorf("socket mode = %v, %v", fi.Mode(), err)
	}
	// A graceful shutdown waits for connections to go idle, and gives a
	// connection that was opened but never used five seconds to do so. The
	// client drops its idle connections first, and the wait covers the
	// server's whole shutdown window either way.
	client.CloseIdleConnections()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("run returned %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("run did not stop within its shutdown window")
	}
}

func TestRunRefusesToStartWithoutAUsableConfigOrSocket(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("lxc-ui refuses to run as root")
	}
	dir := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	if err := run(context.Background(), []string{"-config", filepath.Join(dir, "nope.json"), "-socket", filepath.Join(dir, "s")}, logger); err == nil {
		t.Error("started without a config file")
	}
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte(`{"hostname":"lxc.example.com"}`), 0o640)
	if err := run(context.Background(), []string{"-config", bad, "-socket", filepath.Join(dir, "s")}, logger); err == nil {
		t.Error("started with a config that names no Access team")
	}
	if err := run(context.Background(), []string{"-config", writeConfig(t, dir)}, logger); err == nil || !strings.Contains(err.Error(), "no socket") {
		t.Errorf("started with nowhere to listen: %v", err)
	}
	file := filepath.Join(dir, "plain-file")
	os.WriteFile(file, []byte("x"), 0o600)
	if err := run(context.Background(), []string{"-config", writeConfig(t, dir), "-socket", file}, logger); err == nil {
		t.Error("replaced a regular file with a socket")
	}
	if _, err := os.Stat(file); err != nil {
		t.Error("the regular file was removed")
	}
}

func TestOnlyUnixRefusesTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback TCP in this sandbox")
	}
	if got, err := onlyUnix(ln); err == nil {
		got.Close()
		t.Fatal("a TCP listener was accepted")
	}
	// The refused listener is closed, not leaked.
	if _, err := ln.Accept(); err == nil {
		t.Fatal("the refused TCP listener is still open")
	}
}

// There is no way to ask this program for a TCP port.
func TestNoTCPInTheProgram(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`"tcp"`, "ListenAndServe", "ListenTLS", `Listen("tcp`, "-addr", "-port", "-listen"} {
		if strings.Contains(string(src), bad) {
			t.Errorf("main.go contains %s", bad)
		}
	}
}
