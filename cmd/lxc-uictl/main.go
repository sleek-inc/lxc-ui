// Command lxc-uictl administers an lxc-ui machine: status, verify, repair,
// tenants and upgrades. See internal/ctl.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/sleek-inc/lxc-ui/internal/ctl"
)

// version is set at build time with -ldflags "-X main.version=v0.1.0".
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	os.Exit(ctl.NewEnv(version).Main(ctx, os.Args[1:]))
}
