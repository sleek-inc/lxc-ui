package web

import (
	"net"
	"net/http"
	"os"
	"testing"

	"github.com/sleek-inc/lxc-ui/internal/identity"
)

// TestDevServer serves the console for a person to look at. It is a
// development aid, skipped unless asked for:
//
//	LXCUI_DEV_ADDR=127.0.0.1:8099 go test -run TestDevServer -timeout 0 ./internal/web
//
// It runs the real handlers against the fake daemon and signs every request
// in as alice with a test key, which is exactly what must never exist in the
// shipped binary. That is why it lives in a test file.
func TestDevServer(t *testing.T) {
	addr := os.Getenv("LXCUI_DEV_ADDR")
	if addr == "" {
		t.Skip("set LXCUI_DEV_ADDR to run the development server")
	}
	w := newWorld(t)
	w.d.SetProjectConfig("alice", "limits.containers", "6")
	w.d.SetProjectConfig("alice", "limits.memory", "8GiB")
	w.launch(alice, "alice", "web-01", 1<<30)
	w.launch(alice, "alice", "db-01", 2<<30)
	w.launch(alice, "alice", "build-tmp", 512<<20)
	snap := "/p/alice/instances/db-01/snapshots"
	w.post(alice, snap, snap)
	stop := "/p/alice/instances/build-tmp"
	w.post(alice, stop, stop, "do", "stop")

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("serving alice's console on http://%s", ln.Addr())
	self := "http://" + ln.Addr().String()
	http.Serve(ln, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		r.Header.Set(identity.Header, w.signer.Token(alice))
		// The browser names this listener as the origin; the console expects
		// its public hostname. Only that one origin is translated: anything
		// else the browser sends, "null" included, reaches the console as it
		// would in production, so the dev server cannot hide a refusal.
		if r.Header.Get("Origin") == self {
			r.Header.Set("Origin", "https://"+host)
		}
		w.s.ServeHTTP(rw, r)
	}))
}
