package ctl

import (
	"context"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/incus"
)

func incusProject(name string) incus.Project {
	return incus.Project{Name: name, Config: map[string]string{}}
}

func contextWithTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, d)
}
