// Command lxc-ui is the tenant console. It serves on a unix socket and
// nothing else: there is no flag, config key or code path that opens a TCP
// listener.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/audit"
	"github.com/sleek-inc/lxc-ui/internal/config"
	"github.com/sleek-inc/lxc-ui/internal/csrf"
	"github.com/sleek-inc/lxc-ui/internal/identity"
	"github.com/sleek-inc/lxc-ui/internal/incus"
	"github.com/sleek-inc/lxc-ui/internal/web"
)

// version is set at build time with -ldflags "-X main.version=v0.1.0".
var version = "dev"

func main() {
	logger := log.New(os.Stderr, "lxc-ui: ", 0)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := run(ctx, os.Args[1:], logger); err != nil {
		logger.Print(err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, logger *log.Logger) error {
	fs := flag.NewFlagSet("lxc-ui", flag.ContinueOnError)
	cfgPath := fs.String("config", config.Path, "path of the config file")
	socket := fs.String("socket", "", "unix socket path to listen on when not started by systemd socket activation")
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		fmt.Println(version)
		return nil
	}
	if os.Geteuid() == 0 {
		return errors.New("refusing to run as root; this program needs no privilege and must have none")
	}
	handler, err := build(*cfgPath, logger)
	if err != nil {
		return err
	}
	ln, err := listener(*socket)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      150 * time.Second, // a launch may wait on an image download
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          logger,
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	logger.Printf("version %s serving on %s", version, ln.Addr())
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(shut)
}

// build wires the console from the config file.
func build(cfgPath string, logger *log.Logger) (http.Handler, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}
	memory, err := cfg.Memory()
	if err != nil {
		return nil, err
	}
	verifier, err := identity.NewVerifier(identity.Config{
		Issuer:   cfg.Issuer(),
		Audience: cfg.Audience,
		Keys:     identity.NewJWKS(cfg.Issuer(), nil),
		Tenants:  identity.NewTenantMap(cfg.TenantsMap),
	})
	if err != nil {
		return nil, err
	}
	protector, err := csrf.NewRandom()
	if err != nil {
		return nil, err
	}
	return web.New(web.Config{
		Hostname: cfg.Hostname, Images: cfg.Images, MemoryOptions: memory,
		Verifier: verifier,
		Incus:    &incus.CertConnector{BaseURL: cfg.IncusURL, ServerCert: cfg.IncusServerCert, Dir: cfg.TenantsDir},
		Audit:    audit.Open(cfg.AuditLog, os.Stderr),
		CSRF:     protector,
		Log:      logger,
	})
}

// listener returns the unix socket to serve on: the one systemd passed in, or
// one created at path. Anything that is not a unix socket is refused.
func listener(path string) (net.Listener, error) {
	if os.Getenv("LISTEN_PID") == strconv.Itoa(os.Getpid()) {
		if n := os.Getenv("LISTEN_FDS"); n != "1" {
			return nil, fmt.Errorf("systemd passed %s sockets, want exactly 1", n)
		}
		const fd = 3 // SD_LISTEN_FDS_START
		syscall.CloseOnExec(fd)
		ln, err := net.FileListener(os.NewFile(fd, "systemd socket"))
		if err != nil {
			return nil, fmt.Errorf("systemd socket: %v", err)
		}
		return onlyUnix(ln)
	}
	if path == "" {
		return nil, errors.New("no socket: start through lxc-ui.socket, or pass -socket PATH")
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		os.Remove(path)
	}
	old := syscall.Umask(0o117) // the socket is created 0660
	ln, err := net.Listen("unix", path)
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	return onlyUnix(ln)
}

func onlyUnix(ln net.Listener) (net.Listener, error) {
	if _, ok := ln.(*net.UnixListener); !ok || ln.Addr().Network() != "unix" {
		ln.Close()
		return nil, fmt.Errorf("refusing to serve on a %s socket; lxc-ui serves on a unix socket only", ln.Addr().Network())
	}
	return ln, nil
}
