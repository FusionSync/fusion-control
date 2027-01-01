// Command harness-control is the Layer 1 connectivity control plane:
//   - 5-table PostgreSQL 16 schema (users, nodes, relay_endpoints, connection_records, policy_rules)
//   - go-redis/v9 distributed leases, pairing codes, and live node presence
//   - Gin + validator/v10 REST API + gorilla/websocket signaling hub + optional /internal/derp/verify
//   - Domain-agnostic Policy Center with module callbacks, runtime registration, and Ed25519 tickets
//   - Embedded Mantine v7 web console at /console
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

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

	return srv.Run(ctx)
}
