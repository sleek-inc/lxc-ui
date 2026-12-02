// Package tenancy creates and removes everything a tenant is made of on the
// Incus side: a per-tenant bridge, a restricted project, its default profile
// and a restricted client certificate.
//
// The web app never imports this package. Only lxc-uictl does, as root, over
// the daemon's unix socket. The verification suite builds its two canary
// projects with the same Ensure call that builds real tenants, so what it
// attacks is what tenants actually get.
package tenancy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/incus"
	"github.com/sleek-inc/lxc-ui/internal/lan"
	"github.com/sleek-inc/lxc-ui/internal/limits"
	"github.com/sleek-inc/lxc-ui/internal/names"
)

const (
	// ACLName is the one network ACL shared by every tenant bridge. Its only
	// rule rejects traffic leaving a tenant NIC for the tenant supernet, so a
	// tenant cannot reach another tenant's bridge. Traffic inside one bridge
	// never passes the ACL, so a tenant's own instances still reach each other.
	ACLName = "lxcui-tenants"
	// Supernet holds every tenant bridge: tenant N gets 10.87.N.0/24.
	Supernet = "10.87.0.0/16"
	// NetPrefix names tenant bridges lxt1 … lxt254. Linux caps interface
	// names at 15 bytes, so the project name cannot be used.
	NetPrefix = "lxt"
	// NetOwnerKey records which project a tenant bridge belongs to.
	NetOwnerKey = "user.lxcui.project"
	// CertPrefix starts the trust store name of a tenant certificate.
	CertPrefix = "lxc-ui-"

	DefaultContainers = 10
	DefaultMemory     = "8GiB"
	DefaultPool       = "default"
)

// Spec says what a tenant project should look like.
type Spec struct {
	Project    string
	Containers int    // limits.containers; 0 means DefaultContainers
	Memory     string // limits.memory; "" means DefaultMemory
	Pool       string // storage pool of the root disk; "" means DefaultPool
	// LAN is the tenant's slice of the host's LAN, as lan.Config.ProjectKeys
	// gives it, or nil when the operator has not let this tenant onto the LAN.
	LAN map[string]string
	// AnyName allows the reserved canary names. Only verify sets it.
	AnyName bool
}

func (s *Spec) normalise() error {
	check := names.Project
	if s.AnyName {
		check = names.AnyProject
	}
	if err := check(s.Project); err != nil {
		return fmt.Errorf("project %q: %w", s.Project, err)
	}
	if s.Containers == 0 {
		s.Containers = DefaultContainers
	}
	if s.Containers < 0 {
		return errors.New("the instance limit cannot be negative")
	}
	if s.Memory == "" {
		s.Memory = DefaultMemory
	}
	if _, err := limits.ParseSize(s.Memory); err != nil {
		return fmt.Errorf("memory limit: %w", err)
	}
	if s.Pool == "" {
		s.Pool = DefaultPool
	}
	return nil
}

// Store is where tenant certificates live on disk.
type Store struct {
	Dir string // /var/lib/lxc-ui/tenants
	// UID and GID own the certificate files. Negative leaves them as created.
	UID, GID int
}

func (st Store) paths(project string) (dir, crt, key string) {
	dir = filepath.Join(st.Dir, project)
	return dir, filepath.Join(dir, incus.CertFile), filepath.Join(dir, incus.KeyFile)
}

// Step is one line of what Ensure or Remove did, or would do.
type Step struct {
	Changed bool   // false: already in place
	Destroy bool   // true: this step deletes data
	What    string // "project alice (restricted, isolated uid maps)"
	Verb    string // "create", "delete", "set", "issue", "revoke"
}

// Policy is the security-relevant project config every tenant project must
// carry. Each key is written explicitly, including those that match the
// daemon's defaults, so the intent is on record and drift is detectable.
//
// lanKeys is the tenant's LAN slice, or nil when it has none. A tenant with a
// slice may also attach NICs to the LAN network; one without has every LAN
// key cleared.
func Policy(network string, lanKeys map[string]string) map[string]string {
	p := map[string]string{
		"restricted": "true",
		// "isolated" makes the daemon refuse any container that is privileged
		// or shares a uid range with another container.
		"restricted.containers.privilege":    "isolated",
		"restricted.containers.nesting":      "block",
		"restricted.containers.lowlevel":     "block",
		"restricted.containers.interception": "block",
		"restricted.devices.disk":            "managed",
		"restricted.devices.nic":             "managed",
		"restricted.devices.unix-char":       "block",
		"restricted.devices.unix-block":      "block",
		"restricted.devices.unix-hotplug":    "block",
		"restricted.devices.usb":             "block",
		"restricted.devices.gpu":             "block",
		"restricted.devices.pci":             "block",
		"restricted.devices.proxy":           "block",
		"restricted.devices.infiniband":      "block",
		// Without this a tenant could attach a NIC to any tenant's bridge.
		"restricted.networks.access": network,
		// Snapshots are part of the console; backups (exports) are not.
		"restricted.snapshots": "allow",
		"restricted.backups":   "block",
		// A project's own images, profiles, volumes and buckets. Incus turns
		// these on for a new project; without features.profiles the project
		// has no default profile of its own and its instances take the
		// default project's, which has no isolated uid map and puts eth0 on
		// the engine's shared bridge.
		"features.images":          "true",
		"features.profiles":        "true",
		"features.storage.volumes": "true",
		"features.storage.buckets": "true",
	}
	for _, k := range lan.AllKeys {
		p[k] = lanKeys[k]
	}
	if lanKeys != nil {
		p["restricted.networks.access"] = network + "," + lan.Network
	}
	return p
}

// CheckPolicy lists every way a project's config falls short of Policy.
// An empty result means the project confines its tenant as intended.
// lanKeys is the slice the operator's record gives this project, or nil: a
// project that can reach the LAN without being granted it falls short.
func CheckPolicy(p incus.Project, lanKeys map[string]string) []string {
	var bad []string
	access := p.Config["restricted.networks.access"]
	network, _, _ := strings.Cut(access, ",")
	wantAccess := network
	if lanKeys != nil {
		wantAccess = network + "," + lan.Network
	}
	if !strings.HasPrefix(network, NetPrefix) || access != wantAccess {
		if lanKeys != nil {
			bad = append(bad, fmt.Sprintf("restricted.networks.access=%q, want one %s* bridge and %s", access, NetPrefix, lan.Network))
		} else {
			bad = append(bad, fmt.Sprintf("restricted.networks.access=%q, want exactly one %s* bridge", access, NetPrefix))
		}
	}
	want := Policy(network, lanKeys)
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if k == "restricted.networks.access" {
			continue
		}
		if got := p.Config[k]; got != want[k] {
			bad = append(bad, fmt.Sprintf("%s=%q, want %q", k, got, want[k]))
		}
	}
	for _, k := range widening {
		if v := p.Config[k]; v != "" {
			bad = append(bad, fmt.Sprintf("%s=%q, want it unset", k, v))
		}
	}
	for _, k := range limitKeys {
		if p.Config[k] == "" {
			bad = append(bad, fmt.Sprintf("%s is unset, want a limit", k))
		}
	}
	return bad
}

// widening lists the keys that widen what a tenant may do. They are cleared,
// never kept.
var widening = []string{"restricted.devices.disk.paths", "restricted.idmap.uid", "restricted.idmap.gid"}

// limitKeys must carry a value on every tenant project. Their values are the
// operator's, set by tenant add, so an existing value is never changed; a
// missing one is put back from the Spec.
var limitKeys = []string{"limits.containers", "limits.memory"}

func profile(spec Spec, network string) incus.Profile {
	return incus.Profile{
		Description: "lxc-ui tenant profile. Managed by lxc-uictl.",
		Config:      map[string]string{"security.idmap.isolated": "true"},
		Devices: map[string]map[string]string{
			"root": {"type": "disk", "path": "/", "pool": spec.Pool},
			"eth0": {"type": "nic", "name": "eth0", "network": network,
				// Stop a container from borrowing another one's MAC or IPv4
				// address. security.ipv6_filtering is left off on purpose:
				// Incus refuses to start a NIC with it unless the br_netfilter
				// kernel module is loaded, and tenant bridges carry no IPv6
				// (ipv6.address=none). Router advertisements from a tenant
				// bridge are dropped by the host firewall instead.
				"security.mac_filtering": "true", "security.ipv4_filtering": "true"},
		},
	}
}

func sameProfile(a, b incus.Profile) bool {
	if len(a.Config) != len(b.Config) || len(a.Devices) != len(b.Devices) {
		return false
	}
	for k, v := range a.Config {
		if b.Config[k] != v {
			return false
		}
	}
	for name, dev := range a.Devices {
		other := b.Devices[name]
		if len(dev) != len(other) {
			return false
		}
		for k, v := range dev {
			if other[k] != v {
				return false
			}
		}
	}
	return true
}

func networkFor(nets []incus.Network, project string) (string, bool) {
	for _, n := range nets {
		if strings.HasPrefix(n.Name, NetPrefix) && n.Config[NetOwnerKey] == project {
			return n.Name, true
		}
	}
	return "", false
}

func freeNetwork(nets []incus.Network) (name, cidr string, err error) {
	used := map[int]bool{}
	for _, n := range nets {
		if i, e := strconv.Atoi(strings.TrimPrefix(n.Name, NetPrefix)); e == nil && strings.HasPrefix(n.Name, NetPrefix) {
			used[i] = true
		}
		// A bridge someone else made inside the supernet takes its slot too.
		var a, b, c int
		if _, e := fmt.Sscanf(n.Config["ipv4.address"], "10.87.%d.%d/%d", &a, &b, &c); e == nil {
			used[a] = true
		}
	}
	for i := 1; i <= 254; i++ {
		if !used[i] {
			return NetPrefix + strconv.Itoa(i), fmt.Sprintf("10.87.%d.1/24", i), nil
		}
	}
	return "", "", errors.New("all 254 tenant networks are in use")
}

// Ensure brings one tenant's Incus side to the wanted state and returns what
// it changed. It is idempotent: a second run reports every step unchanged.
// With dryRun it changes nothing and reports what it would change.
func Ensure(ctx context.Context, api *incus.API, st Store, spec Spec, dryRun bool) ([]Step, error) {
	if err := spec.normalise(); err != nil {
		return nil, err
	}
	var steps []Step
	did := func(changed bool, verb, what string) {
		steps = append(steps, Step{Changed: changed, Verb: verb, What: what})
	}

	// 1. The shared ACL.
	if _, err := api.NetworkACL(ctx, ACLName); incus.IsNotFound(err) {
		if !dryRun {
			err := api.CreateNetworkACL(ctx, incus.NetworkACL{
				Name: ACLName, Description: "lxc-ui: tenants cannot reach each other's bridges. Managed by lxc-uictl.",
				Ingress: []incus.ACLRule{},
				Egress:  []incus.ACLRule{{Action: "reject", State: "enabled", Destination: Supernet, Description: "no traffic to other tenants"}},
			})
			if err != nil && !incus.IsConflict(err) {
				return steps, fmt.Errorf("network ACL: %w", err)
			}
		}
		did(true, "create", "network ACL "+ACLName+" (rejects traffic between tenant bridges)")
	} else if err != nil {
		return steps, fmt.Errorf("network ACL: %w", err)
	}

	// 2. The tenant's own bridge.
	nets, err := api.Networks(ctx)
	if err != nil {
		return steps, fmt.Errorf("networks: %w", err)
	}
	network, have := networkFor(nets, spec.Project)
	if !have {
		var cidr string
		if network, cidr, err = freeNetwork(nets); err != nil {
			return steps, err
		}
		if !dryRun {
			err := api.CreateNetwork(ctx, incus.Network{
				Name: network, Type: "bridge", Description: "lxc-ui bridge of project " + spec.Project + ". Managed by lxc-uictl.",
				Config: map[string]string{
					"ipv4.address": cidr, "ipv4.nat": "true", "ipv6.address": "none",
					"security.acls":                        ACLName,
					"security.acls.default.egress.action":  "allow",
					"security.acls.default.ingress.action": "allow",
					NetOwnerKey:                            spec.Project,
				},
			})
			if err != nil {
				return steps, fmt.Errorf("network %s: %w", network, err)
			}
		}
		did(true, "create", fmt.Sprintf("bridge %s (%s) for project %s", network, cidr, spec.Project))
	} else {
		did(false, "create", "bridge "+network)
	}

	// 3. The restricted project.
	want := Policy(network, spec.LAN)
	existing, err := api.Project(ctx, spec.Project)
	switch {
	case incus.IsNotFound(err):
		cfg := map[string]string{"limits.containers": strconv.Itoa(spec.Containers), "limits.memory": spec.Memory}
		for k, v := range want {
			if v != "" {
				cfg[k] = v
			}
		}
		if !dryRun {
			if err := api.CreateProject(ctx, incus.Project{Name: spec.Project, Description: "lxc-ui tenant. Managed by lxc-uictl.", Config: cfg}); err != nil {
				return steps, fmt.Errorf("project %s: %w", spec.Project, err)
			}
		}
		did(true, "create", fmt.Sprintf("project %s (restricted, isolated uid maps)", spec.Project))
		did(true, "set", fmt.Sprintf("limits: %d containers, %s memory", spec.Containers, spec.Memory))
		if spec.LAN != nil {
			did(true, "set", fmt.Sprintf("LAN access: %s on %s", spec.LAN[lan.KeyRange], lan.Network))
		}
	case err != nil:
		return steps, fmt.Errorf("project %s: %w", spec.Project, err)
	default:
		drift := map[string]string{}
		for k, v := range want {
			if existing.Config[k] != v {
				drift[k] = v
			}
		}
		for _, k := range widening {
			if existing.Config[k] != "" {
				drift[k] = ""
			}
		}
		limits := map[string]string{"limits.containers": strconv.Itoa(spec.Containers), "limits.memory": spec.Memory}
		for _, k := range limitKeys {
			if existing.Config[k] == "" {
				drift[k] = limits[k]
			}
		}
		if len(drift) > 0 {
			if !dryRun {
				if err := api.UpdateProjectConfig(ctx, spec.Project, drift); err != nil {
					return steps, fmt.Errorf("project %s: %w", spec.Project, err)
				}
				// Read it back: a daemon that answers success but keeps
				// something else must not pass for a restored policy.
				got, err := api.Project(ctx, spec.Project)
				if err != nil {
					return steps, fmt.Errorf("project %s: %w", spec.Project, err)
				}
				for k, v := range drift {
					if got.Config[k] != v {
						return steps, fmt.Errorf("project %s: the engine accepted %s=%q but now holds %q; the project may not be confined, run lxc-uictl verify", spec.Project, k, v, got.Config[k])
					}
				}
				if bad := CheckPolicy(got, spec.LAN); len(bad) > 0 {
					return steps, fmt.Errorf("project %s falls short of the policy after the change: %s", spec.Project, strings.Join(bad, "; "))
				}
			}
			keys := make([]string, 0, len(drift))
			for k := range drift {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			did(true, "set", fmt.Sprintf("project %s policy restored: %s", spec.Project, strings.Join(keys, ", ")))
		} else {
			did(false, "create", "project "+spec.Project)
		}
	}

	// 4. The default profile: isolated uid map, root disk, one NIC.
	wantProfile := profile(spec, network)
	gotProfile, err := api.Profile(ctx, spec.Project, "default")
	if err != nil && !(dryRun && (incus.IsNotFound(err) || incus.IsForbidden(err))) {
		return steps, fmt.Errorf("default profile: %w", err)
	}
	if err != nil || !sameProfile(gotProfile, wantProfile) {
		if !dryRun {
			if err := api.PutProfile(ctx, spec.Project, "default", wantProfile); err != nil {
				return steps, fmt.Errorf("default profile: %w", err)
			}
		}
		did(true, "set", "default profile: security.idmap.isolated, root disk on pool "+spec.Pool+", eth0 on "+network)
	} else {
		did(false, "set", "default profile")
	}

	// 5. The restricted client certificate.
	changed, err := ensureCert(ctx, api, st, spec.Project, dryRun)
	if err != nil {
		return steps, err
	}
	dir, _, _ := st.paths(spec.Project)
	did(changed, "issue", fmt.Sprintf("client certificate restricted to project %s (%s/)", spec.Project, dir))
	return steps, nil
}

// Fingerprint is the trust store's name for a certificate: SHA-256 of the DER.
func Fingerprint(certPEM []byte) (string, []byte, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", nil, errors.New("not a PEM certificate")
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:]), block.Bytes, nil
}

func ensureCert(ctx context.Context, api *incus.API, st Store, project string, dryRun bool) (bool, error) {
	dir, crtPath, keyPath := st.paths(project)
	trusted, err := api.Certificates(ctx)
	if err != nil {
		return false, fmt.Errorf("trust store: %w", err)
	}
	name := CertPrefix + project

	var fp string
	var der []byte
	if pemBytes, err := os.ReadFile(crtPath); err == nil {
		if _, kerr := os.Stat(keyPath); kerr == nil {
			fp, der, _ = Fingerprint(pemBytes)
		}
	}
	inStore := false
	var stale []string
	for _, c := range trusted {
		ours := c.Name == name
		exact := fp != "" && c.Fingerprint == fp && c.Restricted && len(c.Projects) == 1 && c.Projects[0] == project
		switch {
		case exact:
			inStore = true
		case ours || (fp != "" && c.Fingerprint == fp):
			// Same name with another key, or our key with wider rights.
			stale = append(stale, c.Fingerprint)
		}
	}
	if fp != "" && inStore && len(stale) == 0 {
		return false, nil
	}
	if dryRun {
		return true, nil
	}
	for _, s := range stale {
		if err := api.DeleteCertificate(ctx, s); err != nil && !incus.IsNotFound(err) {
			return false, fmt.Errorf("trust store: %w", err)
		}
	}
	if fp == "" {
		certPEM, keyPEM, err := newClientCert(name)
		if err != nil {
			return false, err
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return false, err
		}
		if err := writeOwned(keyPath, keyPEM, 0o600, st); err != nil {
			return false, err
		}
		if err := writeOwned(crtPath, certPEM, 0o600, st); err != nil {
			return false, err
		}
		if st.UID >= 0 || st.GID >= 0 {
			if err := os.Chown(dir, st.UID, st.GID); err != nil {
				return false, err
			}
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return false, err
		}
		fp, der, _ = Fingerprint(certPEM)
	}
	err = api.AddCertificate(ctx, incus.Certificate{
		Name: name, Type: "client", Restricted: true, Projects: []string{project},
		Certificate: base64.StdEncoding.EncodeToString(der),
		Description: "lxc-ui tenant certificate. Managed by lxc-uictl.",
	})
	if err != nil {
		return false, fmt.Errorf("trust store: %w", err)
	}
	_ = fp
	return true, nil
}

func writeOwned(path string, data []byte, mode os.FileMode, st Store) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	if st.UID >= 0 || st.GID >= 0 {
		if err := os.Chown(tmp, st.UID, st.GID); err != nil {
			return err
		}
	}
	return os.Rename(tmp, path)
}

func newClientCert(cn string) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{Organization: []string{"lxc-ui"}, CommonName: cn},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), nil
}

// Holdings is what a project contains, for the removal preview.
type Holdings struct {
	Exists    bool
	Instances []incus.Instance
	Snapshots int
	SnapBytes int64
}

// Inspect counts what removing a project would destroy.
func Inspect(ctx context.Context, api *incus.API, project string) (Holdings, error) {
	var h Holdings
	if _, err := api.Project(ctx, project); incus.IsNotFound(err) {
		return h, nil
	} else if err != nil {
		return h, err
	}
	h.Exists = true
	list, err := api.Instances(ctx, project)
	if err != nil {
		return h, err
	}
	h.Instances = list
	for _, i := range list {
		h.Snapshots += len(i.Snapshots)
		for _, s := range i.Snapshots {
			h.SnapBytes += s.Size
		}
	}
	return h, nil
}

// Remove deletes a tenant's certificate, instances, project and bridge, in
// that order: the credential dies first. It is idempotent. With dryRun it
// only reports.
func Remove(ctx context.Context, api *incus.API, st Store, project string, anyName, dryRun bool) ([]Step, error) {
	check := names.Project
	if anyName {
		check = names.AnyProject
	}
	if err := check(project); err != nil {
		return nil, fmt.Errorf("project %q: %w", project, err)
	}
	var steps []Step
	did := func(changed, destroy bool, verb, what string) {
		steps = append(steps, Step{Changed: changed, Destroy: destroy, Verb: verb, What: what})
	}

	// 1. Revoke the certificate and remove its files.
	trusted, err := api.Certificates(ctx)
	if err != nil {
		return steps, fmt.Errorf("trust store: %w", err)
	}
	dir, crtPath, _ := st.paths(project)
	fileFP := ""
	if b, err := os.ReadFile(crtPath); err == nil {
		fileFP, _, _ = Fingerprint(b)
	}
	revoked := false
	for _, c := range trusted {
		if c.Name == CertPrefix+project || (fileFP != "" && c.Fingerprint == fileFP) {
			if !dryRun {
				if err := api.DeleteCertificate(ctx, c.Fingerprint); err != nil && !incus.IsNotFound(err) {
					return steps, fmt.Errorf("trust store: %w", err)
				}
			}
			revoked = true
		}
	}
	if _, err := os.Stat(dir); err == nil {
		if !dryRun {
			if err := os.RemoveAll(dir); err != nil {
				return steps, err
			}
		}
		revoked = true
	}
	did(revoked, false, "revoke", "client certificate "+project)

	// 2. Instances, with their snapshots.
	h, err := Inspect(ctx, api, project)
	if err != nil {
		return steps, fmt.Errorf("project %s: %w", project, err)
	}
	if len(h.Instances) > 0 {
		var list []string
		for _, i := range h.Instances {
			list = append(list, fmt.Sprintf("%s (%s)", i.Name, strings.ToLower(i.Status)))
			if dryRun {
				continue
			}
			if i.Status != incus.StatusStopped {
				if err := api.SetState(ctx, project, i.Name, incus.ActionStop, true); err != nil {
					return steps, fmt.Errorf("stop %s: %w", i.Name, err)
				}
			}
			if err := api.DeleteInstance(ctx, project, i.Name); err != nil && !incus.IsNotFound(err) {
				return steps, fmt.Errorf("delete %s: %w", i.Name, err)
			}
		}
		did(true, true, "delete", fmt.Sprintf("%s: %s", plural(len(h.Instances), "container"), strings.Join(list, ", ")))
		if h.Snapshots > 0 {
			did(true, true, "delete", fmt.Sprintf("%s, %s", plural(h.Snapshots, "snapshot"), limits.FormatSize(h.SnapBytes)))
		}
	}

	// 3. The project. Older daemons have no force delete, so it is emptied
	// by hand: cached images and extra profiles go first.
	if h.Exists {
		if !dryRun {
			imgs, err := api.ImageFingerprints(ctx, project)
			if err != nil {
				return steps, fmt.Errorf("images: %w", err)
			}
			for _, fp := range imgs {
				if err := api.DeleteImage(ctx, project, fp); err != nil && !incus.IsNotFound(err) {
					return steps, fmt.Errorf("image %s: %w", fp, err)
				}
			}
			profs, err := api.Profiles(ctx, project)
			if err != nil {
				return steps, fmt.Errorf("profiles: %w", err)
			}
			for _, p := range profs {
				if p.Name != "default" {
					if err := api.DeleteProfile(ctx, project, p.Name); err != nil && !incus.IsNotFound(err) {
						return steps, fmt.Errorf("profile %s: %w", p.Name, err)
					}
				}
			}
			if err := api.DeleteProject(ctx, project); err != nil && !incus.IsNotFound(err) {
				return steps, fmt.Errorf("project %s: %w", project, err)
			}
		}
		did(true, true, "delete", "project "+project)
	} else {
		did(false, false, "delete", "project "+project)
	}

	// 4. The bridge, once nothing uses it.
	nets, err := api.Networks(ctx)
	if err != nil {
		return steps, fmt.Errorf("networks: %w", err)
	}
	if network, ok := networkFor(nets, project); ok {
		if !dryRun {
			if err := api.DeleteNetwork(ctx, network); err != nil && !incus.IsNotFound(err) {
				return steps, fmt.Errorf("network %s: %w", network, err)
			}
		}
		did(true, false, "delete", "bridge "+network)
	}
	return steps, nil
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// Client builds the TLS client a tenant's certificate gives.
func Client(st Store, project, baseURL string, serverCertPEM []byte) (*incus.API, error) {
	_, crtPath, keyPath := st.paths(project)
	pair, err := loadPair(crtPath, keyPath)
	if err != nil {
		return nil, err
	}
	return incus.NewTLS(baseURL, serverCertPEM, pair)
}
