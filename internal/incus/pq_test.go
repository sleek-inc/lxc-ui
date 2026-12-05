package incus_test

import (
	"crypto/tls"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sleek-inc/lxc-ui/internal/incus"
)

// daemon is a stand-in HTTPS listener with the pinned certificate, whose
// key exchange the test chooses.
func daemon(t *testing.T, groups []tls.CurveID) (*httptest.Server, []byte) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"type":"sync","status":"Success","status_code":200,"metadata":{"auth":"trusted","environment":{"server_version":"6.0.5"}}}`)
	}))
	srv.TLS = &tls.Config{CurvePreferences: groups}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pin := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	return srv, pin
}

// The tenant client speaks to the daemon over a hybrid ML-KEM key exchange
// and refuses a daemon that offers only a classical one.
func TestTenantClientRequiresPostQuantumKeyExchange(t *testing.T) {
	srv, pin := daemon(t, []tls.CurveID{tls.X25519MLKEM768})
	api, err := incus.NewTLS(srv.URL, pin, tls.Certificate{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := api.Server(t.Context()); err != nil {
		t.Fatalf("hybrid daemon refused: %v", err)
	}

	srv, pin = daemon(t, []tls.CurveID{tls.X25519, tls.CurveP256})
	api, err = incus.NewTLS(srv.URL, pin, tls.Certificate{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := api.Server(t.Context()); err == nil || !strings.Contains(err.Error(), "tls") {
		t.Fatalf("classical daemon: got %v, want a TLS refusal", err)
	}
}
