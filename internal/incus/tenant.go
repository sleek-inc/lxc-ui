package incus

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/sleek-inc/lxc-ui/internal/limits"
	"github.com/sleek-inc/lxc-ui/internal/names"
)

// Actions a tenant can run on an instance.
const (
	ActionStart   = "start"
	ActionStop    = "stop"
	ActionRestart = "restart"
)

// Tenant is everything the web app can do, confined to one project. The
// project is fixed when the value is made and no method takes one.
type Tenant interface {
	Project() string
	Instances(ctx context.Context) ([]Instance, error)
	Instance(ctx context.Context, name string) (Instance, error)
	Launch(ctx context.Context, name, image string, memory int64, createdBy string, nic NIC) error
	SetState(ctx context.Context, name, action string) error
	Delete(ctx context.Context, name string) error
	Snapshot(ctx context.Context, name, snapshot string) error
	Limits(ctx context.Context) (limits.Limits, error)
	// ProjectConfig is the project's own config: its limits and policy.
	ProjectConfig(ctx context.Context) (map[string]string, error)
}

// Connector hands out the Tenant for a project.
type Connector interface {
	Tenant(project string) (Tenant, error)
}

// ProjectClient is a Tenant backed by the REST API.
type ProjectClient struct {
	api     *API
	project string
}

// InProject confines an API to one project.
func (a *API) InProject(project string) *ProjectClient {
	return &ProjectClient{api: a, project: project}
}

func (c *ProjectClient) Project() string { return c.project }

func (c *ProjectClient) Instances(ctx context.Context) ([]Instance, error) {
	return c.api.Instances(ctx, c.project)
}

func (c *ProjectClient) Instance(ctx context.Context, name string) (Instance, error) {
	if err := names.Instance(name); err != nil {
		return Instance{}, &Error{Code: 404, Message: "Instance not found"}
	}
	return c.api.Instance(ctx, c.project, name)
}

// NIC says where a new container's eth0 goes. The zero NIC keeps the
// profile's: the tenant's own bridge, behind NAT.
type NIC struct {
	// Network is a managed network to attach eth0 to instead, such as the
	// host's LAN. The project's restricted.networks.access still decides.
	Network string
	// NetworkConfig is cloud-init network configuration for a fixed
	// address; empty means the image's own DHCP client asks for one.
	NetworkConfig string
	// UserData is cloud-init user data sent with NetworkConfig, for images
	// that need more than the network configuration; usually empty.
	UserData string
	// Address is recorded on the instance next to NetworkConfig, so the
	// console knows which addresses its tenant has handed out.
	Address string
}

// CloudVariant is the image alias that carries cloud-init, which a fixed
// address needs. images.linuxcontainers.org publishes one per image.
func CloudVariant(alias string) string { return alias + "/cloud" }

// Launch creates and starts a container from an image alias. The image
// server is fixed; the caller chooses only the alias, and the web app only
// passes aliases from the operator's list.
func (c *ProjectClient) Launch(ctx context.Context, name, image string, memory int64, createdBy string, nic NIC) error {
	if err := names.Instance(name); err != nil {
		return err
	}
	if memory <= 0 {
		return limits.ErrBadRequest
	}
	post := InstancePost{
		Name: name, Type: "container", Start: true, Profiles: []string{"default"},
		Source: InstanceSource{Type: "image", Server: ImageServer, Protocol: ImageProtocol, Alias: image},
		Config: map[string]string{"limits.memory": limits.IncusSize(memory), KeyImage: image, KeyCreatedBy: createdBy},
	}
	if nic.Network != "" {
		post.Devices = map[string]map[string]string{"eth0": {"type": "nic", "name": "eth0", "network": nic.Network}}
	}
	if nic.NetworkConfig != "" {
		post.Source.Alias = CloudVariant(image)
		post.Config[KeyNetworkConfig] = nic.NetworkConfig
		post.Config[KeyLANAddress] = nic.Address
		if nic.UserData != "" {
			post.Config[KeyUserData] = nic.UserData
		}
	}
	return c.api.CreateInstance(ctx, c.project, post)
}

func (c *ProjectClient) SetState(ctx context.Context, name, action string) error {
	if err := names.Instance(name); err != nil {
		return err
	}
	switch action {
	case ActionStart:
		return c.api.SetState(ctx, c.project, name, action, false)
	case ActionStop, ActionRestart:
		return c.api.SetState(ctx, c.project, name, action, true)
	}
	return fmt.Errorf("incus: unknown action %q", action)
}

// Delete stops the instance if it runs, then deletes it with its snapshots.
func (c *ProjectClient) Delete(ctx context.Context, name string) error {
	in, err := c.Instance(ctx, name)
	if err != nil {
		return err
	}
	if in.Status != StatusStopped {
		if err := c.api.SetState(ctx, c.project, name, ActionStop, true); err != nil {
			return err
		}
	}
	return c.api.DeleteInstance(ctx, c.project, name)
}

func (c *ProjectClient) Snapshot(ctx context.Context, name, snapshot string) error {
	if err := names.Instance(name); err != nil {
		return err
	}
	if err := names.Snapshot(snapshot); err != nil {
		return err
	}
	return c.api.CreateSnapshot(ctx, c.project, name, snapshot)
}

func (c *ProjectClient) ProjectConfig(ctx context.Context) (map[string]string, error) {
	p, err := c.api.Project(ctx, c.project)
	if err != nil {
		return nil, err
	}
	if p.Config == nil {
		p.Config = map[string]string{}
	}
	return p.Config, nil
}

func (c *ProjectClient) Limits(ctx context.Context) (limits.Limits, error) {
	cfg, err := c.ProjectConfig(ctx)
	if err != nil {
		return limits.Limits{}, err
	}
	return limits.FromProjectConfig(cfg)
}

// Usage adds up what a list of instances holds against the project limits.
func Usage(list []Instance) limits.Usage {
	u := limits.Usage{Instances: len(list)}
	for _, i := range list {
		u.MemoryBytes += i.MemoryLimit
	}
	return u
}

// CertConnector builds each tenant's client from that tenant's own
// certificate on disk:
//
//	<Dir>/<project>/client.crt
//	<Dir>/<project>/client.key
//
// The project name is validated before it touches a path, and a client is
// only ever returned for the exact project asked for. There is no shared or
// default certificate to fall back to.
type CertConnector struct {
	BaseURL    string // https://127.0.0.1:8443
	ServerCert string // path of the daemon's pinned certificate
	Dir        string // /var/lib/lxc-ui/tenants

	mu    sync.Mutex
	cache map[string]cached
}

type cached struct {
	api   *API
	stamp string
}

const (
	CertFile = "client.crt"
	KeyFile  = "client.key"
)

func stamp(paths ...string) (string, error) {
	s := ""
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			return "", err
		}
		s += fmt.Sprintf("%d/%d;", fi.ModTime().UnixNano(), fi.Size())
	}
	return s, nil
}

func (c *CertConnector) Tenant(project string) (Tenant, error) {
	if err := names.Project(project); err != nil {
		return nil, fmt.Errorf("incus: no client for project %q: %w", project, err)
	}
	dir := filepath.Join(c.Dir, project)
	crt, key := filepath.Join(dir, CertFile), filepath.Join(dir, KeyFile)
	st, err := stamp(crt, key, c.ServerCert)
	if err != nil {
		return nil, fmt.Errorf("incus: no certificate for project %s: %w", project, err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.cache[project]; ok && e.stamp == st {
		return e.api.InProject(project), nil
	}
	pair, err := tls.LoadX509KeyPair(crt, key)
	if err != nil {
		return nil, fmt.Errorf("incus: certificate for project %s: %w", project, err)
	}
	server, err := os.ReadFile(c.ServerCert)
	if err != nil {
		return nil, errors.New("incus: cannot read the pinned daemon certificate")
	}
	api, err := NewTLS(c.BaseURL, server, pair)
	if err != nil {
		return nil, err
	}
	if c.cache == nil {
		c.cache = map[string]cached{}
	}
	if old, ok := c.cache[project]; ok {
		old.api.Close()
	}
	c.cache[project] = cached{api: api, stamp: st}
	return api.InProject(project), nil
}
