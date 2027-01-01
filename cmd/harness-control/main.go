// Command harness-control is the single master control program for the Harness matrix:
//   - Core connectivity control plane (always on): 5 tables (users, nodes, relay_endpoints,
//     connection_records, policy_rules), auth, signaling WS, optional /internal/derp/verify,
//     domain-agnostic Policy Center with Ed25519 tickets, and /console UI.
//   - Optional built-in compute module (HARNESS_MODULE_COMPUTE=true, default off):
//     instances table, scheduling, Redis leases, Click-to-Wake, /v1/instances & /v1/hosts,
//     southbound executor driver (pkg/southbound/v1), and Instances/Hosts console pages.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/FusionSync/harness-control/internal/modules/compute"
	"github.com/FusionSync/harness-control/pkg/server"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(logger); err != nil {
		logger.Error("harness-control exited with error", "err", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	cfg, err := server.LoadConfig()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	srv, err := server.New(ctx, cfg, server.WithLogger(logger))
	if err != nil {
		return err
	}
	defer srv.Close()

	if cfg.Modules.Compute.Enabled {
		if _, err := compute.Register(ctx, srv, compute.OptionsFromConfig(cfg)); err != nil {
			return fmt.Errorf("register compute module: %w", err)
		}
		logger.Info("enabled optional compute module (HARNESS_MODULE_COMPUTE=true)")
	}

	return srv.Run(ctx)
}
