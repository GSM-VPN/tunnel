// Command vpn-server runs the GSM VPN server: the Rust Tunnel Core as a child
// process plus the Gateway connection that decides which peers may use it.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/GSM-VPN/tunnel/internal/controller"
	"github.com/GSM-VPN/tunnel/internal/protocol"
	"github.com/GSM-VPN/tunnel/internal/vpnserver"
)

const (
	// tunnelMTU is the largest UDP payload; the TUN interface gets 40 less.
	tunnelMTU      = 1400
	expiryInterval = 10 * time.Second
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(logger); err != nil {
		logger.Error("vpn server stopped", "error", err)
		os.Exit(1)
	}
}

// loadEnvironment reads ENV_FILE, or the `.env` next to the executable, so that
// the service works regardless of its working directory.
func loadEnvironment() error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	directory := filepath.Dir(executable)
	path := os.Getenv("ENV_FILE")
	if path == "" {
		path = filepath.Join(directory, ".env")
	}
	if err := vpnserver.LoadEnvFile(path); err != nil {
		return err
	}
	return vpnserver.PrepareEnvironment(directory)
}

func run(logger *slog.Logger) error {
	if err := loadEnvironment(); err != nil {
		return fmt.Errorf("environment: %w", err)
	}
	config, err := vpnserver.LoadConfig()
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	core := controller.NewCoreController(config.Core, controller.DefaultRestartPolicy())
	core.SetLogger(logger)
	core.SetConfiguration(protocol.NetworkConfiguration{
		UDPPort: uint16(config.InternalUDPPort),
		MTU:     tunnelMTU,
	})
	if err := core.Start(ctx); err != nil {
		return err
	}
	defer func() { _ = core.Stop() }()

	peers := vpnserver.NewPeers(core)
	registration := &vpnserver.Registration{Config: config, Peers: peers, Core: core, Logger: logger}
	api := vpnserver.API{
		Peers: peers, Core: core, Authenticator: config.Authenticator,
		ServerID: registration.ServerID, Logger: logger, PublicKey: config.PublicKey,
	}
	server := &http.Server{
		Addr:              net.JoinHostPort(os.Getenv("BIND_HOST"), strconv.Itoa(config.HTTPPort)),
		Handler:           api.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
	}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		return err
	}
	failed := make(chan error, 2)
	go func() {
		if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
			failed <- err
		}
	}()
	// A Core that cannot be kept alive ends the process so that the service
	// manager restarts it.
	go func() {
		err := core.Wait(ctx)
		if ctx.Err() == nil {
			failed <- fmt.Errorf("tunnel core ended: %w", errors.Join(err, controller.ErrCoreUnhealthy))
		}
	}()
	go registration.Run(ctx)
	go func() {
		ticker := time.NewTicker(expiryInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := peers.RemoveExpired(ctx); err != nil {
					logger.Warn("remove expired peers", "error", err)
				}
			}
		}
	}()
	logger.Info("vpn server listening", "http_port", config.HTTPPort, "udp_port", config.InternalUDPPort)

	select {
	case <-ctx.Done():
		err = nil
	case err = <-failed:
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = server.Shutdown(shutdown)
	return err
}
