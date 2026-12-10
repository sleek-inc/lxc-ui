package incus

import (
	"encoding/json"
	"sort"
	"strconv"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/limits"
)

// Config keys lxc-ui writes on the instances it launches.
const (
	KeyImage     = "user.lxcui.image"      // the image alias the tenant picked
	KeyCreatedBy = "user.lxcui.created-by" // the email that launched it
	// KeyLANAddress is the fixed LAN address lxc-ui gave the instance.
	// It matches lan.KeyAddress.
	KeyLANAddress = "user.lxcui.lan.address"
	// KeyNetworkConfig is cloud-init's network configuration.
	KeyNetworkConfig = "cloud-init.network-config"
	// KeyUserData is cloud-init's user data.
	KeyUserData = "cloud-init.user-data"
)

// ImageServer is the only image source lxc-ui ever names. Tenants choose an
// alias from an operator-set list; they never choose the server.
const (
	ImageServer   = "https://images.linuxcontainers.org"
	ImageProtocol = "simplestreams"
)

// Server is the part of GET /1.0 the tools read.
type Server struct {
	Config        map[string]string `json:"config"`
	APIExtensions []string          `json:"api_extensions"`
	Auth          string            `json:"auth"`
	Environment   struct {
		ServerVersion string   `json:"server_version"`
		Addresses     []string `json:"addresses"`
	} `json:"environment"`
}

// Project is an Incus project.
type Project struct {
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Config      map[string]string `json:"config"`
	UsedBy      []string          `json:"used_by,omitempty"`
}

// Profile is an Incus profile.
type Profile struct {
	Name        string                       `json:"name,omitempty"`
	Description string                       `json:"description"`
	Config      map[string]string            `json:"config"`
	Devices     map[string]map[string]string `json:"devices"`
}

// Certificate is a trust store entry.
type Certificate struct {
	Fingerprint string   `json:"fingerprint,omitempty"`
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Restricted  bool     `json:"restricted"`
	Projects    []string `json:"projects"`
	Certificate string   `json:"certificate"`
	Description string   `json:"description,omitempty"`
}

// Network is a managed network.
type Network struct {
	Name        string            `json:"name"`
	Type        string            `json:"type"`
	Managed     bool              `json:"managed,omitempty"`
	Description string            `json:"description"`
	Config      map[string]string `json:"config"`
	UsedBy      []string          `json:"used_by,omitempty"`
}

// ACLRule is one network ACL rule.
type ACLRule struct {
	Action      string `json:"action"`
	State       string `json:"state"`
	Description string `json:"description,omitempty"`
	Source      string `json:"source,omitempty"`
	Destination string `json:"destination,omitempty"`
}

// NetworkACL is a network ACL.
type NetworkACL struct {
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Ingress     []ACLRule `json:"ingress"`
	Egress      []ACLRule `json:"egress"`
}

// InstanceSource says where a new instance's root filesystem comes from.
type InstanceSource struct {
	Type     string `json:"type"` // "image" or "none"
	Server   string `json:"server,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Alias    string `json:"alias,omitempty"`
}

// InstancePost is the body of POST /1.0/instances.
type InstancePost struct {
	Name     string                       `json:"name"`
	Type     string                       `json:"type"`
	Source   InstanceSource               `json:"source"`
	Config   map[string]string            `json:"config,omitempty"`
	Devices  map[string]map[string]string `json:"devices,omitempty"`
	Profiles []string                     `json:"profiles,omitempty"`
	Start    bool                         `json:"start"`
}

// Status values, as the daemon spells them.
const (
	StatusRunning = "Running"
	StatusStopped = "Stopped"
	StatusFrozen  = "Frozen"
	StatusError   = "Error"
)

type apiAddress struct {
	Family  string `json:"family"`
	Address string `json:"address"`
	Scope   string `json:"scope"`
}

type apiState struct {
	Memory struct {
		Usage int64 `json:"usage"`
	} `json:"memory"`
	CPU struct {
		Usage int64 `json:"usage"`
	} `json:"cpu"`
	Network map[string]struct {
		Addresses []apiAddress `json:"addresses"`
	} `json:"network"`
}

type apiSnapshot struct {
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	Stateful  bool      `json:"stateful"`
	Size      int64     `json:"size"`
}

type apiInstance struct {
	Name            string                       `json:"name"`
	Status          string                       `json:"status"`
	Type            string                       `json:"type"`
	Project         string                       `json:"project"`
	CreatedAt       time.Time                    `json:"created_at"`
	Config          map[string]string            `json:"config"`
	ExpandedConfig  map[string]string            `json:"expanded_config"`
	ExpandedDevices map[string]map[string]string `json:"expanded_devices"`
	State           *apiState                    `json:"state"`
	Snapshots       []apiSnapshot                `json:"snapshots"`
}

// Instance is one container as the console shows it.
type Instance struct {
	Name      string
	Project   string
	Type      string
	Status    string
	Image     string // alias it was launched from, "" when unknown
	CreatedAt time.Time
	CreatedBy string

	MemoryLimit int64 // bytes, 0 when unset
	MemoryUsage int64 // bytes, 0 unless running
	CPUNanos    int64 // cumulative CPU time, 0 unless running
	IPv4        []string
	IPv6        []string
	UIDBase     int64 // first host uid of its range, -1 when not allocated

	Config          map[string]string // expanded: profiles applied
	ExpandedDevices map[string]map[string]string
	Snapshots       []Snapshot
}

// Running reports whether processes are running.
func (i Instance) Running() bool { return i.Status == StatusRunning }

// Snapshot is a point-in-time copy of one instance.
type Snapshot struct {
	Name      string
	CreatedAt time.Time
	Stateful  bool
	Size      int64
}

func (a *apiInstance) toInstance() Instance {
	cfg := a.ExpandedConfig
	if cfg == nil {
		cfg = a.Config
	}
	if cfg == nil {
		cfg = map[string]string{}
	}
	in := Instance{
		Name: a.Name, Project: a.Project, Type: a.Type, Status: a.Status, CreatedAt: a.CreatedAt,
		Image: cfg[KeyImage], CreatedBy: cfg[KeyCreatedBy], Config: cfg, ExpandedDevices: a.ExpandedDevices, UIDBase: -1,
	}
	if in.Image == "" {
		in.Image = cfg["image.description"]
	}
	if v := cfg["limits.memory"]; v != "" {
		if b, err := limits.ParseSize(v); err == nil {
			in.MemoryLimit = b
		}
	}
	if v := cfg["volatile.idmap.base"]; v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			in.UIDBase = n
		}
	}
	if a.State != nil && a.Status == StatusRunning {
		in.MemoryUsage = a.State.Memory.Usage
		in.CPUNanos = a.State.CPU.Usage
		ifaces := make([]string, 0, len(a.State.Network))
		for name := range a.State.Network {
			ifaces = append(ifaces, name)
		}
		sort.Strings(ifaces)
		for _, name := range ifaces {
			if name == "lo" {
				continue
			}
			for _, ad := range a.State.Network[name].Addresses {
				if ad.Scope != "global" {
					continue
				}
				switch ad.Family {
				case "inet":
					in.IPv4 = append(in.IPv4, ad.Address)
				case "inet6":
					in.IPv6 = append(in.IPv6, ad.Address)
				}
			}
		}
	}
	for _, s := range a.Snapshots {
		in.Snapshots = append(in.Snapshots, Snapshot{Name: s.Name, CreatedAt: s.CreatedAt, Stateful: s.Stateful, Size: s.Size})
	}
	return in
}

// IDMapEntry is one line of an instance's serialized id map
// (volatile.idmap.next and volatile.last_state.idmap).
type IDMapEntry struct {
	IsUID    bool  `json:"Isuid"`
	IsGID    bool  `json:"Isgid"`
	HostID   int64 `json:"Hostid"`
	NSID     int64 `json:"Nsid"`
	MapRange int64 `json:"Maprange"`
}

// ParseIDMap decodes a serialized id map.
func ParseIDMap(s string) ([]IDMapEntry, error) {
	if s == "" {
		return nil, nil
	}
	var m []IDMapEntry
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return nil, err
	}
	return m, nil
}
