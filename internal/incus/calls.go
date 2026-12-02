package incus

import (
	"context"
	"net/http"
	"net/url"
)

// Server reads GET /1.0.
func (a *API) Server(ctx context.Context) (Server, error) {
	var s Server
	return s, a.call(ctx, http.MethodGet, "/1.0", nil, nil, &s)
}

// ---- projects ----

func (a *API) Projects(ctx context.Context) ([]Project, error) {
	var p []Project
	return p, a.call(ctx, http.MethodGet, "/1.0/projects", url.Values{"recursion": {"1"}}, nil, &p)
}

func (a *API) Project(ctx context.Context, name string) (Project, error) {
	var p Project
	return p, a.call(ctx, http.MethodGet, "/1.0/projects/"+url.PathEscape(name), nil, nil, &p)
}

func (a *API) CreateProject(ctx context.Context, p Project) error {
	return a.call(ctx, http.MethodPost, "/1.0/projects", nil, p, nil)
}

// UpdateProjectConfig sets the given config keys of a project and keeps every
// other key as it is. An empty value removes the key.
//
// It reads the project, merges the changes into its config, and writes the
// whole config back with PUT, guarded by the ETag of what it read: a change
// made in between makes the daemon answer 412, and the merge is redone. PATCH
// is never used here. Incus 6.0.5's PATCH handler for projects
// (cmd/incusd/api_project.go, projectPatch) merges the old keys into a map it
// then discards, so a PATCH of one key replaces the whole config, dropping
// restricted=true and the limits with it. Observed on Ubuntu 26.04's Incus
// 6.0.5.
func (a *API) UpdateProjectConfig(ctx context.Context, name string, changes map[string]string) error {
	path := "/1.0/projects/" + url.PathEscape(name)
	for attempt := 0; ; attempt++ {
		var p Project
		etag, err := a.callETag(ctx, http.MethodGet, path, nil, nil, &p, "")
		if err != nil {
			return err
		}
		cfg := make(map[string]string, len(p.Config)+len(changes))
		for k, v := range p.Config {
			cfg[k] = v
		}
		for k, v := range changes {
			if v == "" {
				delete(cfg, k)
			} else {
				cfg[k] = v
			}
		}
		body := map[string]any{"description": p.Description, "config": cfg}
		_, err = a.callETag(ctx, http.MethodPut, path, nil, body, nil, etag)
		if code(err) == http.StatusPreconditionFailed && etag != "" && attempt < 4 {
			continue
		}
		return err
	}
}

func (a *API) DeleteProject(ctx context.Context, name string) error {
	return a.call(ctx, http.MethodDelete, "/1.0/projects/"+url.PathEscape(name), nil, nil, nil)
}

// ---- profiles ----

func (a *API) Profile(ctx context.Context, project, name string) (Profile, error) {
	var p Profile
	return p, a.call(ctx, http.MethodGet, "/1.0/profiles/"+url.PathEscape(name), projectQuery(project), nil, &p)
}

func (a *API) Profiles(ctx context.Context, project string) ([]Profile, error) {
	var p []Profile
	q := projectQuery(project)
	q.Set("recursion", "1")
	return p, a.call(ctx, http.MethodGet, "/1.0/profiles", q, nil, &p)
}

// PutProfile replaces a profile's config and devices.
func (a *API) PutProfile(ctx context.Context, project, name string, p Profile) error {
	p.Name = ""
	return a.call(ctx, http.MethodPut, "/1.0/profiles/"+url.PathEscape(name), projectQuery(project), p, nil)
}

func (a *API) DeleteProfile(ctx context.Context, project, name string) error {
	return a.call(ctx, http.MethodDelete, "/1.0/profiles/"+url.PathEscape(name), projectQuery(project), nil, nil)
}

// ---- trust store ----

func (a *API) Certificates(ctx context.Context) ([]Certificate, error) {
	var c []Certificate
	return c, a.call(ctx, http.MethodGet, "/1.0/certificates", url.Values{"recursion": {"1"}}, nil, &c)
}

// AddCertificate adds a client certificate. c.Certificate must be the base64
// of the DER bytes, the one form every supported Incus version accepts.
func (a *API) AddCertificate(ctx context.Context, c Certificate) error {
	return a.call(ctx, http.MethodPost, "/1.0/certificates", nil, c, nil)
}

func (a *API) DeleteCertificate(ctx context.Context, fingerprint string) error {
	return a.call(ctx, http.MethodDelete, "/1.0/certificates/"+url.PathEscape(fingerprint), nil, nil, nil)
}

// ---- networks ----

func (a *API) Networks(ctx context.Context) ([]Network, error) {
	var n []Network
	return n, a.call(ctx, http.MethodGet, "/1.0/networks", url.Values{"recursion": {"1"}}, nil, &n)
}

func (a *API) CreateNetwork(ctx context.Context, n Network) error {
	return a.call(ctx, http.MethodPost, "/1.0/networks", nil, n, nil)
}

func (a *API) DeleteNetwork(ctx context.Context, name string) error {
	return a.call(ctx, http.MethodDelete, "/1.0/networks/"+url.PathEscape(name), nil, nil, nil)
}

func (a *API) NetworkACL(ctx context.Context, name string) (NetworkACL, error) {
	var acl NetworkACL
	return acl, a.call(ctx, http.MethodGet, "/1.0/network-acls/"+url.PathEscape(name), nil, nil, &acl)
}

func (a *API) CreateNetworkACL(ctx context.Context, acl NetworkACL) error {
	return a.call(ctx, http.MethodPost, "/1.0/network-acls", nil, acl, nil)
}

// ---- images ----

// ImageFingerprints lists the images cached in a project.
func (a *API) ImageFingerprints(ctx context.Context, project string) ([]string, error) {
	var imgs []struct {
		Fingerprint string `json:"fingerprint"`
	}
	q := projectQuery(project)
	q.Set("recursion", "1")
	if err := a.call(ctx, http.MethodGet, "/1.0/images", q, nil, &imgs); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(imgs))
	for _, i := range imgs {
		out = append(out, i.Fingerprint)
	}
	return out, nil
}

func (a *API) DeleteImage(ctx context.Context, project, fingerprint string) error {
	return a.call(ctx, http.MethodDelete, "/1.0/images/"+url.PathEscape(fingerprint), projectQuery(project), nil, nil)
}

// ---- instances ----

// Instances lists a project's instances with their state and snapshots.
func (a *API) Instances(ctx context.Context, project string) ([]Instance, error) {
	q := projectQuery(project)
	q.Set("recursion", "2")
	return a.instances(ctx, q)
}

// AllInstances lists every project's instances. A restricted certificate is
// refused.
func (a *API) AllInstances(ctx context.Context) ([]Instance, error) {
	return a.instances(ctx, url.Values{"all-projects": {"true"}, "recursion": {"2"}})
}

func (a *API) instances(ctx context.Context, q url.Values) ([]Instance, error) {
	var raw []apiInstance
	if err := a.call(ctx, http.MethodGet, "/1.0/instances", q, nil, &raw); err != nil {
		return nil, err
	}
	out := make([]Instance, 0, len(raw))
	for i := range raw {
		out = append(out, raw[i].toInstance())
	}
	return out, nil
}

func (a *API) Instance(ctx context.Context, project, name string) (Instance, error) {
	var raw apiInstance
	q := projectQuery(project)
	q.Set("recursion", "1")
	if err := a.call(ctx, http.MethodGet, "/1.0/instances/"+url.PathEscape(name), q, nil, &raw); err != nil {
		return Instance{}, err
	}
	return raw.toInstance(), nil
}

func (a *API) CreateInstance(ctx context.Context, project string, p InstancePost) error {
	return a.call(ctx, http.MethodPost, "/1.0/instances", projectQuery(project), p, nil)
}

// SetState runs start, stop or restart. Stop and restart are forced after
// the timeout, so a hung init cannot hold the request.
func (a *API) SetState(ctx context.Context, project, name, action string, force bool) error {
	body := map[string]any{"action": action, "timeout": 30, "force": force}
	return a.call(ctx, http.MethodPut, "/1.0/instances/"+url.PathEscape(name)+"/state", projectQuery(project), body, nil)
}

func (a *API) DeleteInstance(ctx context.Context, project, name string) error {
	return a.call(ctx, http.MethodDelete, "/1.0/instances/"+url.PathEscape(name), projectQuery(project), nil, nil)
}

func (a *API) CreateSnapshot(ctx context.Context, project, name, snapshot string) error {
	body := map[string]any{"name": snapshot, "stateful": false}
	return a.call(ctx, http.MethodPost, "/1.0/instances/"+url.PathEscape(name)+"/snapshots", projectQuery(project), body, nil)
}
