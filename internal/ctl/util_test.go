package ctl

import "github.com/sleek-inc/lxc-ui/internal/incus"

func incusProject(name string) incus.Project {
	return incus.Project{Name: name, Config: map[string]string{}}
}
