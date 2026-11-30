// Command fakeaccess stands in for Cloudflare Access in tests/live: it serves
// a key set at /cdn-cgi/access/certs and issues tokens signed with that key.
//
// It exists so the real lxc-ui binary can be driven end to end on a test
// machine that has no Cloudflare account. It is never part of a release, and
// it only works where the machine has been told to trust it: the test adds
// its certificate to the trust store and points the team domain at 127.0.0.1.
//
//	fakeaccess serve DIR TEAM_DOMAIN       serve the key set over HTTPS on 127.0.0.1:443
//	fakeaccess token DIR TEAM_DOMAIN AUD EMAIL   print a token for EMAIL
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/identity/identitytest"
)

const kid = "fakeaccess-1"

func die(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "fakeaccess:", err)
		os.Exit(1)
	}
}

// signingKey loads the RSA key from dir, creating it on first use.
func signingKey(dir string) *rsa.PrivateKey {
	path := filepath.Join(dir, "signing.key")
	if b, err := os.ReadFile(path); err == nil {
		block, _ := pem.Decode(b)
		k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		die(err)
		return k
	}
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	die(err)
	die(os.MkdirAll(dir, 0o700))
	die(os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}), 0o600))
	return k
}

// serverCert makes a self-signed certificate for the team domain and writes
// it to dir/ca.crt for the test to add to the trust store.
func serverCert(dir, domain string) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	die(err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: domain}, DNSNames: []string{domain},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	die(err)
	die(os.WriteFile(filepath.Join(dir, "ca.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644))
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func main() {
	if len(os.Args) < 4 {
		die(fmt.Errorf("usage: fakeaccess serve DIR TEAM_DOMAIN | fakeaccess token DIR TEAM_DOMAIN AUD EMAIL"))
	}
	dir, domain := os.Args[2], os.Args[3]
	key := signingKey(dir)
	switch os.Args[1] {
	case "serve":
		enc := base64.RawURLEncoding
		set, _ := json.Marshal(map[string]any{"keys": []map[string]string{{
			"kid": kid, "kty": "RSA", "alg": "RS256", "use": "sig",
			"n": enc.EncodeToString(key.N.Bytes()), "e": enc.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
		mux := http.NewServeMux()
		mux.HandleFunc("GET /cdn-cgi/access/certs", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Write(set)
		})
		srv := &http.Server{Addr: "127.0.0.1:443", Handler: mux, ReadHeaderTimeout: 5 * time.Second,
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{serverCert(dir, domain)}}}
		die(srv.ListenAndServeTLS("", ""))
	case "token":
		if len(os.Args) != 6 {
			die(fmt.Errorf("usage: fakeaccess token DIR TEAM_DOMAIN AUD EMAIL"))
		}
		now := time.Now()
		fmt.Println(identitytest.SignWith(key, kid, map[string]any{
			"iss": "https://" + domain, "aud": []string{os.Args[4]}, "email": os.Args[5], "type": "app",
			"iat": now.Add(-time.Minute).Unix(), "nbf": now.Add(-time.Minute).Unix(), "exp": now.Add(10 * time.Minute).Unix(),
		}))
	default:
		die(fmt.Errorf("unknown command %q", os.Args[1]))
	}
}
