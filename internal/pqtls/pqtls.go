// Package pqtls is the one TLS client policy of lxc-ui and lxc-uictl: TLS 1.3
// with hybrid post-quantum key exchange, and nothing else.
//
// Every outbound TLS connection either program makes goes through Config:
// the Incus API on loopback, the Access key set, the Cloudflare API, the
// public hostname and the release downloads. A peer that cannot do a hybrid
// ML-KEM key exchange is refused; there is no classical fallback.
//
// Measured on 2026-12-05 with a client restricted to X25519MLKEM768:
// sleek-inc.github.io, api.cloudflare.com, *.cloudflareaccess.com and
// raw.githubusercontent.com accept it; github.com and api.github.com refuse
// it, which is why releases are served from GitHub Pages.
package pqtls

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"slices"
	"time"
)

// Groups are the key exchanges offered, in order of preference. Each is a
// hybrid of a classical curve and ML-KEM (FIPS 203), so the exchange holds
// while either half holds. Pure ML-KEM and classical-only groups are left
// out on purpose.
var Groups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

// Config is a client configuration with the policy applied. Callers may set
// more fields on it; they must not change MinVersion or CurvePreferences.
func Config() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: slices.Clone(Groups),
		VerifyConnection: Check,
	}
}

// Check refuses a finished handshake whose key exchange is not one of
// Groups. CurvePreferences already makes that impossible; this is the second
// lock, so a change of defaults in a later Go cannot open it silently.
func Check(cs tls.ConnectionState) error {
	if cs.Version != tls.VersionTLS13 {
		return fmt.Errorf("pqtls: negotiated %s, want TLS 1.3", tls.VersionName(cs.Version))
	}
	if !slices.Contains(Groups, cs.CurveID) {
		return fmt.Errorf("pqtls: negotiated key exchange %v, which is not post-quantum", cs.CurveID)
	}
	return nil
}

// Transport is http.DefaultTransport with the policy applied.
func Transport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = Config()
	return t
}

// Client is an HTTP client with the policy applied.
func Client(timeout time.Duration) *http.Client {
	return &http.Client{Transport: Transport(), Timeout: timeout}
}
