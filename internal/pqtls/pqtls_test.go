package pqtls

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// server starts an HTTPS server with the given TLS settings and returns a
// policy client that trusts it.
func server(t *testing.T, cfg *tls.Config) (*httptest.Server, *http.Client) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.TLS.CurveID.String())
	}))
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	c := Client(5 * time.Second)
	c.Transport.(*http.Transport).TLSClientConfig.RootCAs = pool
	return srv, c
}

func TestHybridServerIsAccepted(t *testing.T) {
	for _, g := range Groups {
		srv, c := server(t, &tls.Config{CurvePreferences: []tls.CurveID{g}})
		resp, err := c.Get(srv.URL)
		if err != nil {
			t.Fatalf("%v: %v", g, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(b) != g.String() {
			t.Fatalf("server saw %s, want %v", b, g)
		}
	}
}

func TestClassicalServerIsRefused(t *testing.T) {
	cases := map[string]*tls.Config{
		"X25519 only":   {CurvePreferences: []tls.CurveID{tls.X25519}},
		"P-256 only":    {CurvePreferences: []tls.CurveID{tls.CurveP256}},
		"TLS 1.2 only":  {MaxVersion: tls.VersionTLS12},
		"pure ML-KEM":   {CurvePreferences: []tls.CurveID{tls.MLKEM1024}},
		"P-384, TLS1.3": {MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.CurveP384}},
	}
	for name, cfg := range cases {
		srv, c := server(t, cfg)
		resp, err := c.Get(srv.URL)
		if err == nil {
			resp.Body.Close()
			t.Fatalf("%s: connection was accepted", name)
		}
	}
}

func TestCheckIsTheSecondLock(t *testing.T) {
	if err := Check(tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768}); err != nil {
		t.Fatal(err)
	}
	for _, cs := range []tls.ConnectionState{
		{Version: tls.VersionTLS13, CurveID: tls.X25519},
		{Version: tls.VersionTLS12, CurveID: tls.X25519MLKEM768},
		{Version: tls.VersionTLS13, CurveID: tls.MLKEM1024},
	} {
		if err := Check(cs); err == nil || !strings.Contains(err.Error(), "pqtls") {
			t.Fatalf("%+v: %v", cs, err)
		}
	}
}

func TestConfigIsAFreshCopy(t *testing.T) {
	a := Config()
	a.CurvePreferences[0] = tls.X25519
	if Config().CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatal("Config shares its CurvePreferences slice")
	}
}
