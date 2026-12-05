// Package incus is a small client for the Incus REST API, written against the
// documented API of Incus 6.0 LTS and later. It covers exactly what lxc-ui and
// lxc-uictl need and nothing else.
//
// There are two ways in. The web app uses NewTLS with one tenant's restricted
// client certificate against https://127.0.0.1:8443, so the daemon itself
// refuses anything outside that tenant's project. The admin tool uses NewUnix
// on the daemon's root-only unix socket.
package incus

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/pqtls"
)

const (
	maxBody = 32 << 20
	// waitSeconds is one long-poll on an operation.
	waitSeconds = 20
)

// ErrStillRunning is returned when the caller's context ends while an
// operation is still in progress on the daemon. The operation continues.
var ErrStillRunning = errors.New("the operation is still running")

// Error is an error answer from the daemon.
type Error struct {
	Code    int // HTTP-style code: 400, 403, 404, 409, 412, 500
	Message string
}

func (e *Error) Error() string { return fmt.Sprintf("incus: %s (%d)", e.Message, e.Code) }

// IsNotFound reports a 404 from the daemon.
func IsNotFound(err error) bool { return code(err) == http.StatusNotFound }

// IsForbidden reports a 403 from the daemon.
func IsForbidden(err error) bool { return code(err) == http.StatusForbidden }

// IsConflict reports a 409 from the daemon, such as a name already in use.
func IsConflict(err error) bool { return code(err) == http.StatusConflict }

// IsRefused reports that the daemon answered the request with an error of its
// own, as opposed to not being reachable at all. The code alone does not say
// why: Incus 6.0 answers 403 when a certificate reaches outside its projects,
// but reports a project policy or limit that forbids the request (privileged
// container, host path, instance limit) with code 500 and a message that
// names the rule. Observed on Incus 6.0.4.
func IsRefused(err error) bool { return code(err) >= 400 }

func code(err error) int {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return 0
}

// API is a connection to one daemon under one credential.
type API struct {
	base string
	hc   *http.Client
}

// NewUnix talks to the daemon's unix socket. Only root and incus-admin can
// open it, and lxc-ui never does.
func NewUnix(socket string) *API {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
		MaxIdleConns:    2,
		IdleConnTimeout: 30 * time.Second,
	}
	return &API{base: "http://incus", hc: &http.Client{Transport: tr, Timeout: 2 * time.Minute}}
}

// NewTLS talks to the daemon's HTTPS listener with a client certificate.
// The daemon's certificate is self-signed, so it is pinned: the connection is
// refused unless the server presents exactly serverCertPEM.
func NewTLS(base string, serverCertPEM []byte, cert tls.Certificate) (*API, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" || strings.Trim(u.Path, "/") != "" {
		return nil, fmt.Errorf("incus: base URL must look like https://127.0.0.1:8443, got %q", base)
	}
	block, _ := pem.Decode(serverCertPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("incus: pinned server certificate is not PEM")
	}
	pinned, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("incus: pinned server certificate: %v", err)
	}
	// TLS 1.3 with hybrid ML-KEM key exchange only, like every other client.
	cfg := pqtls.Config()
	cfg.Certificates = []tls.Certificate{cert}
	// Chain verification is replaced by an exact match on the leaf.
	// VerifyConnection runs on every handshake, resumed ones included.
	cfg.InsecureSkipVerify = true
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := pqtls.Check(cs); err != nil {
			return fmt.Errorf("incus: %w", err)
		}
		if len(cs.PeerCertificates) == 0 || !bytes.Equal(cs.PeerCertificates[0].Raw, pinned.Raw) {
			return errors.New("incus: the daemon presented a certificate other than the pinned one")
		}
		return nil
	}
	tr := &http.Transport{
		TLSClientConfig:     cfg,
		MaxIdleConns:        4,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
		Proxy:               nil, // never through a proxy
	}
	return &API{base: "https://" + u.Host, hc: &http.Client{Transport: tr, Timeout: 2 * time.Minute}}, nil
}

// Close drops idle connections.
func (a *API) Close() { a.hc.CloseIdleConnections() }

type envelope struct {
	Type      string          `json:"type"`
	Operation string          `json:"operation"`
	ErrorCode int             `json:"error_code"`
	Error     string          `json:"error"`
	Metadata  json.RawMessage `json:"metadata"`
}

type operation struct {
	ID         string `json:"id"`
	StatusCode int    `json:"status_code"`
	Err        string `json:"err"`
}

// call performs one request. For an asynchronous answer it waits for the
// operation to finish. out, if not nil, receives the metadata of a
// synchronous answer.
func (a *API) call(ctx context.Context, method, path string, q url.Values, body, out any) error {
	_, err := a.callETag(ctx, method, path, q, body, out, "")
	return err
}

// callETag is call with an If-Match header, when ifMatch is not empty, and
// it returns the ETag header of a synchronous answer.
func (a *API) callETag(ctx context.Context, method, path string, q url.Values, body, out any, ifMatch string) (string, error) {
	env, etag, err := a.send(ctx, method, path, q, body, ifMatch)
	if err != nil {
		return "", err
	}
	return etag, a.finish(ctx, method, path, env, out)
}

func (a *API) finish(ctx context.Context, method, path string, env *envelope, out any) error {
	switch env.Type {
	case "sync":
		if out != nil && len(env.Metadata) > 0 {
			if err := json.Unmarshal(env.Metadata, out); err != nil {
				return fmt.Errorf("incus: %s %s: unexpected answer: %v", method, path, err)
			}
		}
		return nil
	case "async":
		return a.wait(ctx, env.Operation)
	}
	return fmt.Errorf("incus: %s %s: unknown response type %q", method, path, env.Type)
}

func (a *API) roundTrip(ctx context.Context, method, path string, q url.Values, body any) (*envelope, error) {
	env, _, err := a.send(ctx, method, path, q, body, "")
	return env, err
}

// send performs one request and returns its envelope and ETag header.

func (a *API) send(ctx context.Context, method, path string, q url.Values, body any, ifMatch string) (*envelope, string, error) {
	if !strings.HasPrefix(path, "/1.0") {
		return nil, "", fmt.Errorf("incus: refusing path %q", path)
	}
	u := a.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, "", err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, "", err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if ifMatch != "" {
		req.Header.Set("If-Match", ifMatch)
	}
	resp, err := a.hc.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("incus: %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, "", fmt.Errorf("incus: %s %s: %w", method, path, err)
	}
	if len(raw) > maxBody {
		return nil, "", fmt.Errorf("incus: %s %s: answer is too large", method, path)
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		if resp.StatusCode >= 400 {
			return nil, "", &Error{Code: resp.StatusCode, Message: http.StatusText(resp.StatusCode)}
		}
		return nil, "", fmt.Errorf("incus: %s %s: answer is not JSON", method, path)
	}
	if env.Type == "error" || resp.StatusCode >= 400 {
		c := env.ErrorCode
		if c == 0 {
			c = resp.StatusCode
		}
		msg := env.Error
		if msg == "" {
			msg = http.StatusText(c)
		}
		return nil, "", &Error{Code: c, Message: msg}
	}
	return &env, resp.Header.Get("ETag"), nil
}

// wait long-polls an operation until it succeeds, fails, or ctx ends.
func (a *API) wait(ctx context.Context, opPath string) error {
	if !strings.HasPrefix(opPath, "/1.0/operations/") || strings.ContainsAny(opPath, "?#") {
		return fmt.Errorf("incus: unexpected operation path %q", opPath)
	}
	q := url.Values{"timeout": {fmt.Sprint(waitSeconds)}}
	for {
		env, err := a.roundTrip(ctx, http.MethodGet, opPath+"/wait", q, nil)
		if err != nil {
			if ctx.Err() != nil {
				return ErrStillRunning
			}
			return err
		}
		var op operation
		if err := json.Unmarshal(env.Metadata, &op); err != nil {
			return fmt.Errorf("incus: operation answer: %v", err)
		}
		switch {
		case op.StatusCode == 200:
			return nil
		case op.StatusCode >= 400:
			msg := op.Err
			if msg == "" {
				msg = "operation failed"
			}
			return &Error{Code: http.StatusBadRequest, Message: msg}
		}
		// Still running: poll again unless the caller has given up.
		if ctx.Err() != nil {
			return ErrStillRunning
		}
	}
}

func projectQuery(project string) url.Values { return url.Values{"project": {project}} }
