package ctl

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/config"
	"github.com/sleek-inc/lxc-ui/internal/names"
)

// The Cloudflare side of an install, done once through the v4 API:
// a locally-configured tunnel, a reusable Access policy, a self-hosted
// Access application, and last of all the DNS record. Endpoints and field
// names follow developers.cloudflare.com/api as of November 2026.
//
// The API token arrives in the environment, is held in memory for the length
// of this call, and is written nowhere.

type cloudflare struct {
	ctx   context.Context
	e     *Env
	token string
}

type cfEnvelope struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result json.RawMessage `json:"result"`
}

func (c *cloudflare) call(method, path string, q url.Values, body, out any) error {
	u := c.e.CloudflareAPI + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(c.ctx, method, u, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.e.HTTP.Do(req)
	if err != nil {
		// The error text of net/http can carry the URL but never headers.
		return fmt.Errorf("cloudflare %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSmall))
	if err != nil {
		return fmt.Errorf("cloudflare %s %s: %w", method, path, err)
	}
	var env cfEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("cloudflare %s %s answered %s with a body that is not JSON", method, path, resp.Status)
	}
	if !env.Success || resp.StatusCode >= 400 {
		msgs := []string{}
		for _, e := range env.Errors {
			msgs = append(msgs, fmt.Sprintf("%s (code %d)", e.Message, e.Code))
		}
		if len(msgs) == 0 {
			msgs = append(msgs, resp.Status)
		}
		return fmt.Errorf("cloudflare %s %s: %s", method, path, strings.Join(msgs, "; "))
	}
	if out != nil {
		if err := json.Unmarshal(env.Result, out); err != nil {
			return fmt.Errorf("cloudflare %s %s: unexpected result: %v", method, path, err)
		}
	}
	return nil
}

type cfZone struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Account struct {
		ID string `json:"id"`
	} `json:"account"`
}

// zoneFor finds the zone a hostname belongs to by trying each parent name.
func (c *cloudflare) zoneFor(hostname string) (cfZone, error) {
	labels := strings.Split(hostname, ".")
	for i := 0; i+1 < len(labels); i++ {
		var zones []cfZone
		name := strings.Join(labels[i:], ".")
		if err := c.call(http.MethodGet, "/zones", url.Values{"name": {name}}, nil, &zones); err != nil {
			return cfZone{}, err
		}
		for _, z := range zones {
			if z.Name == name && z.ID != "" && z.Account.ID != "" {
				return z, nil
			}
		}
	}
	return cfZone{}, fmt.Errorf("the API token can see no zone for %s. It needs Zone Read and DNS Edit on that zone", hostname)
}

func (e *Env) edgeApply(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("edge apply", flag.ContinueOnError)
	hostname := fs.String("hostname", "", "")
	rawEmail := fs.String("email", "", "")
	if extra, err := parse(fs, args); err != nil || extra != "" {
		return usagef("edge apply takes --hostname and --email")
	}
	if !config.ValidHostname(*hostname) {
		return usagef("--hostname must be a plain lowercase DNS name such as lxc.example.com")
	}
	email, err := names.NormalizeEmail(*rawEmail)
	if err != nil {
		return usagef("--email must be the first admin's email address")
	}
	token := strings.TrimSpace(e.Getenv("CLOUDFLARE_API_TOKEN"))
	if token == "" {
		return usagef("the Cloudflare API token must be in the environment as CLOUDFLARE_API_TOKEN; it is used once and stored nowhere")
	}
	c := &cloudflare{ctx: ctx, e: e, token: token}

	// 0. The token. A user token verifies at /user/tokens/verify. An
	// account-owned token (cfat_...) is refused there and verifies at
	// /accounts/ID/tokens/verify instead, which needs the account ID that
	// only the zone lookup gives.
	var verify struct {
		Status string `json:"status"`
	}
	userErr := c.call(http.MethodGet, "/user/tokens/verify", nil, nil, &verify)
	zone, err := c.zoneFor(*hostname)
	if err != nil {
		if userErr != nil {
			return fmt.Errorf("the API token was refused: %w", userErr)
		}
		return err
	}
	if userErr != nil {
		if err := c.call(http.MethodGet, "/accounts/"+url.PathEscape(zone.Account.ID)+"/tokens/verify", nil, nil, &verify); err != nil {
			return fmt.Errorf("the API token was refused both as a user token (%v) and as a token of account %s (%v)", userErr, zone.Account.ID, err)
		}
	}
	if verify.Status != "active" {
		return fmt.Errorf("the API token is %s, not active", verify.Status)
	}
	acct := "/accounts/" + url.PathEscape(zone.Account.ID)
	var org struct {
		AuthDomain string `json:"auth_domain"`
	}
	if err := c.call(http.MethodGet, acct+"/access/organizations", nil, nil, &org); err != nil || !config.ValidHostname(org.AuthDomain) {
		return fmt.Errorf("cannot read the Zero Trust team domain (%v). Open Zero Trust in the Cloudflare dashboard once to choose a team name, and give the token Access: Organizations, Identity Providers, and Groups Read", err)
	}
	e.step("ok", fmt.Sprintf("token active; zone %s; team %s", zone.Name, org.AuthDomain))

	// 1. The tunnel. Its secret is made here and stays on this machine.
	// The tunnel is named lxc-ui-HOSTNAME, unless the hostname already
	// starts with lxc-ui. Installs before v0.2.1 always prefixed it, so a
	// tunnel under that older name is still found and kept.
	tunnelName, legacyName := tunnelNames(*hostname)
	var tunnels []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	tunnelID := ""
	for _, name := range []string{legacyName, tunnelName} {
		if name == "" || tunnelID != "" {
			continue
		}
		if err := c.call(http.MethodGet, acct+"/cfd_tunnel", url.Values{"name": {name}, "is_deleted": {"false"}}, nil, &tunnels); err != nil {
			return err
		}
		for _, t := range tunnels {
			if t.Name == name {
				tunnelID, tunnelName = t.ID, name
			}
		}
	}
	tunnelUID, tunnelGID := -1, -1
	if e.Root == "" || e.Root == "/" {
		a, err := e.account(TunnelUser)
		if err != nil {
			return fmt.Errorf("the %s account does not exist yet: %w", TunnelUser, err)
		}
		tunnelUID, tunnelGID = a.UID, a.GID
	}
	credsPath := func(id string) string { return pathTunnelDir + "/" + id + ".json" }
	if tunnelID != "" {
		if !validUUID(tunnelID) {
			return fmt.Errorf("cloudflare returned an unusable tunnel id %q", tunnelID)
		}
		if _, err := os.Stat(e.P(credsPath(tunnelID))); err != nil {
			return fmt.Errorf("a tunnel named %s exists in Cloudflare but its secret is not on this machine. Delete that tunnel in the dashboard (Networking > Tunnels) and run the installer again", tunnelName)
		}
		e.step("ok", "tunnel "+tunnelName+" (already in place)")
	} else {
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return err
		}
		var created struct {
			ID string `json:"id"`
		}
		body := map[string]string{"name": tunnelName, "tunnel_secret": base64.StdEncoding.EncodeToString(secret), "config_src": "local"}
		if err := c.call(http.MethodPost, acct+"/cfd_tunnel", nil, body, &created); err != nil {
			return err
		}
		if !validUUID(created.ID) {
			return fmt.Errorf("cloudflare returned an unusable tunnel id %q", created.ID)
		}
		tunnelID = created.ID
		creds, _ := json.Marshal(map[string]string{"AccountTag": zone.Account.ID, "TunnelSecret": body["tunnel_secret"], "TunnelID": tunnelID})
		if err := writeFile(e.P(credsPath(tunnelID)), append(creds, '\n'), 0o400, tunnelUID, tunnelGID); err != nil {
			return err
		}
		e.step("ok", "tunnel "+tunnelName+" created; its secret is in "+credsPath(tunnelID))
	}

	// 2. Access: a reusable policy, then the application that uses it.
	policyName := "lxc-ui " + *hostname
	var policies []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := c.call(http.MethodGet, acct+"/access/policies", url.Values{"per_page": {"1000"}}, nil, &policies); err != nil {
		return err
	}
	policyID := ""
	for _, p := range policies {
		if p.Name == policyName {
			policyID = p.ID
		}
	}
	if policyID == "" {
		var created struct {
			ID string `json:"id"`
		}
		body := map[string]any{"name": policyName, "decision": "allow", "include": []any{map[string]any{"email": map[string]string{"email": email}}}}
		if err := c.call(http.MethodPost, acct+"/access/policies", nil, body, &created); err != nil {
			return err
		}
		policyID = created.ID
		if err := writeFile(e.P(pathAccessSeed), []byte(email+"\n"), 0o600, -1, -1); err != nil {
			return err
		}
		e.step("ok", fmt.Sprintf("Access policy %q created, allowing %s", policyName, email))
	} else {
		// An existing policy is the operator's list of people. It is not
		// rewritten here.
		e.step("ok", fmt.Sprintf("Access policy %q (already in place, left as it is)", policyName))
	}
	var apps []struct {
		ID     string `json:"id"`
		Domain string `json:"domain"`
		AUD    string `json:"aud"`
	}
	if err := c.call(http.MethodGet, acct+"/access/apps", url.Values{"domain": {*hostname}, "exact": {"true"}}, nil, &apps); err != nil {
		return err
	}
	aud := ""
	for _, a := range apps {
		if a.Domain == *hostname {
			aud = a.AUD
		}
	}
	if aud == "" {
		var created struct {
			AUD string `json:"aud"`
		}
		body := map[string]any{"name": "lxc-ui (" + *hostname + ")", "domain": *hostname, "type": "self_hosted", "session_duration": "24h",
			"app_launcher_visible": false, "policies": []any{map[string]any{"id": policyID, "precedence": 1}}}
		if err := c.call(http.MethodPost, acct+"/access/apps", nil, body, &created); err != nil {
			return err
		}
		aud = created.AUD
		e.step("ok", "Access application for "+*hostname+" created")
	} else {
		e.step("ok", "Access application for "+*hostname+" (already in place)")
	}
	if len(aud) < 16 || strings.ContainsAny(aud, " \n\"'") {
		return errors.New("cloudflare returned no usable AUD tag for the Access application")
	}

	// 3. Local files: cloudflared's config, then the app's.
	team := strings.TrimSuffix(org.AuthDomain, ".cloudflareaccess.com")
	tunnelCfg := fmt.Sprintf(`# Managed by lxc-uictl. Do not edit by hand.
tunnel: %s
credentials-file: %s
metrics: %s
no-autoupdate: true
# Post-quantum only: QUIC to Cloudflare's edge (outbound UDP 7844) with
# hybrid ML-KEM key exchange, and no fallback to HTTP/2 or to a classical
# key exchange.
protocol: quic
post-quantum: true
ingress:
  - hostname: %s
    service: unix:%s
    originRequest:
      # cloudflared checks the Access token too, before the app does.
      access:
        required: true
        teamName: %s
        audTag:
          - %s
  - service: http_status:404
`, tunnelID, credsPath(tunnelID), TunnelMetrics, *hostname, pathSocket, team, aud)
	if err := writeFile(e.P(pathTunnelDir+"/config.yml"), []byte(tunnelCfg), 0o644, -1, -1); err != nil {
		return err
	}
	cfg, err := config.Load(e.P(pathConfig))
	if err != nil {
		cfg = config.Defaults()
	}
	cfg.Hostname, cfg.TeamDomain, cfg.Audience = *hostname, org.AuthDomain, aud
	if err := cfg.Validate(); err != nil {
		return err
	}
	_, appGID, err := e.ids()
	if err != nil {
		return err
	}
	rootUID := -1
	if appGID >= 0 {
		rootUID = 0
	}
	if err := writeFile(e.P(pathConfig), cfg.Marshal(), 0o640, rootUID, appGID); err != nil {
		return err
	}
	e.step("ok", "wrote "+pathTunnelDir+"/config.yml and "+pathConfig)

	// 4. DNS, last: the name only starts to resolve once Access guards it.
	var records []struct {
		ID      string `json:"id"`
		Type    string `json:"type"`
		Content string `json:"content"`
	}
	zonePath := "/zones/" + url.PathEscape(zone.ID) + "/dns_records"
	if err := c.call(http.MethodGet, zonePath, url.Values{"name": {*hostname}}, nil, &records); err != nil {
		return err
	}
	target := tunnelID + ".cfargotunnel.com"
	switch {
	case len(records) == 1 && records[0].Type == "CNAME" && records[0].Content == target:
		e.step("ok", "DNS record "+*hostname+" (already in place)")
	case len(records) > 0:
		return fmt.Errorf("%s already has a %s record pointing at %s. It was left alone. Remove it, or choose another hostname, then run the installer again", *hostname, records[0].Type, records[0].Content)
	default:
		body := map[string]any{"type": "CNAME", "name": *hostname, "content": target, "proxied": true}
		if err := c.call(http.MethodPost, zonePath, nil, body, nil); err != nil {
			return err
		}
		e.step("ok", "DNS record "+*hostname+" -> "+target)
		// Nothing on this machine may look the name up before the record
		// has reached Cloudflare's name servers. A resolver that asks too
		// early remembers the miss for the zone's negative-cache time,
		// 30 minutes on the zone of the first real install, and verify's
		// Access check then fails for that long.
		e.step("wait", fmt.Sprintf("%d s for the record to reach Cloudflare's name servers before anything looks it up", int(dnsSettle/time.Second)))
		e.sleep(dnsSettle)
	}
	e.step("todo", "revoke the Cloudflare API token now. It was used once and is stored nowhere on this machine")
	return nil
}

// tunnelNames is the tunnel's name for a hostname, and the name an install
// before v0.2.1 gave it when that differs.
func tunnelNames(hostname string) (name, legacy string) {
	if strings.HasPrefix(hostname, "lxc-ui-") || strings.HasPrefix(hostname, "lxc-ui.") {
		return hostname, "lxc-ui-" + hostname
	}
	return "lxc-ui-" + hostname, ""
}

// dnsSettle is how long edge apply waits after creating the DNS record.
const dnsSettle = 60 * time.Second

func validUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
