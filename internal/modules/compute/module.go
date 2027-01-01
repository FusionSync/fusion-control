package compute

import (
	"context"
	"embed"
	"net/http"
	"os"
	"strings"
	"time"

	computemigrations "github.com/FusionSync/harness-control/internal/modules/compute/migrations"
	"github.com/FusionSync/harness-control/internal/pkg/clock"
	"github.com/FusionSync/harness-control/pkg/server"
)

//go:embed locales/*.json
var localeFiles embed.FS

// Options configures the optional first-party compute module registered into harness-control.
type Options struct {
	SupervisorToken  string
	PublicBaseURL    string
	LeaseTTL         time.Duration
	WakeHoldTTL      time.Duration
	WakeRetry        time.Duration
	Clock            clock.Clock
	Hosts            *HostRegistry
	ProviderRegistry *ProviderRegistry
	HTTPClient       *http.Client
}

// Runtime exposes the wired compute services for programmatic inspection (e.g. tests).
type Runtime struct {
	Hosts     *HostRegistry
	Providers *ProviderRegistry
	Service   *Service
}

// OptionsFromConfig builds compute.Options from a server.Config.
func OptionsFromConfig(cfg server.Config) Options {
	tok := strings.TrimSpace(cfg.Modules.Compute.SupervisorToken)
	if p := strings.TrimSpace(cfg.Modules.Compute.SupervisorTokenFile); p != "" {
		if raw, err := os.ReadFile(p); err == nil {
			if s := strings.TrimSpace(string(raw)); s != "" {
				tok = s
			}
		}
	}
	return Options{
		SupervisorToken: tok,
		PublicBaseURL:   cfg.PublicBaseURL,
		LeaseTTL:        cfg.Modules.Compute.LeaseTTL,
		WakeHoldTTL:     cfg.Modules.Compute.WakeHoldTTL,
		WakeRetry:       cfg.Modules.Compute.WakeRetryAfter,
	}
}

// Register constructs and registers the optional compute module into srv via srv.RegisterModule.
func Register(ctx context.Context, srv *server.Server, opts Options) (*Runtime, error) {
	mod, rt, err := NewModule(opts)
	if err != nil {
		return nil, err
	}
	if err := srv.RegisterModule(ctx, mod); err != nil {
		return nil, err
	}
	return rt, nil
}

// NewModule constructs the first-party optional `compute` server.Module for harness-control.
//
// When enabled via HARNESS_MODULE_COMPUTE=true, it registers:
//   - Isolated goose migrations for the `instances` table (zero foreign keys, nullable node_id)
//   - The `compute` policy capability domain + computeDomainHandler callbacks
//   - Localized en / zh-CN message catalogs for compute errors and capability descriptions
//   - Resource ownership checker for policy resource_type "instance"
//   - Core console navigation entries ("Instances" at /compute/instances and "Hosts" at /compute/hosts)
//   - /v1/instances and /v1/hosts route groups plus mesh OnNodeRegister, OnNodeReady, and WakeHook callbacks
func NewModule(opts Options) (server.Module, *Runtime, error) {
	clk := opts.Clock
	if clk == nil {
		clk = clock.Real()
	}
	hosts := opts.Hosts
	if hosts == nil {
		hosts = NewHostRegistry(clk)
	}
	providers := opts.ProviderRegistry
	if providers == nil {
		providers = NewProviderRegistry()
	}
	if _, exists := providers.Get(ProviderSupervisorSlot); !exists {
		providers.Register(ProviderSupervisorSlot, NewSupervisorSlotProvider(hosts, opts.SupervisorToken, opts.HTTPClient))
	}

	rt := &Runtime{
		Hosts:     hosts,
		Providers: providers,
	}

	mod := server.Module{
		Name: PolicyDomain,
		Migrations: &server.MigrationSpec{
			Postgres:  computemigrations.PostgresFS(),
			SQLite:    computemigrations.SQLiteFS(),
			TableName: "goose_db_version_compute",
		},
		Policy: &server.PolicyModule{
			Capabilities: PolicyCapabilities(),
			Handler:      NewDomainHandler(),
		},
		I18n: &server.I18nCatalog{
			FS: localeFiles,
			Files: map[string]string{
				"en":    "locales/en.json",
				"zh-CN": "locales/zh-CN.json",
			},
		},
		ResourceOwnerCheckers: map[string]server.ResourceOwnerChecker{
			PolicyResourceInstance: func(ctx context.Context, p server.Principal, resourceID string) (bool, error) {
				if rt.Service == nil {
					return false, ErrNotFound
				}
				return rt.Service.CheckOwnership(ctx, p, resourceID)
			},
		},
		ConsoleNav: []server.ConsoleNavEntry{
			{
				ID:        "compute-instances",
				Module:    PolicyDomain,
				Group:     "Compute",
				Label:     "Instances",
				Path:      "/compute/instances",
				Icon:      "cpu",
				AdminOnly: false,
				Order:     10,
			},
			{
				ID:        "compute-hosts",
				Module:    PolicyDomain,
				Group:     "Compute",
				Label:     "Hosts",
				Path:      "/compute/hosts",
				Icon:      "server",
				AdminOnly: true,
				Order:     20,
			},
		},
		MountRoutes: func(rc server.RouteContext) error {
			svc := NewService(ServiceConfig{
				DB:               rc.DB,
				Hosts:            hosts,
				ProviderRegistry: providers,
				PublicBaseURL:    opts.PublicBaseURL,
				LeaseTTL:         opts.LeaseTTL,
				WakeHoldTTL:      opts.WakeHoldTTL,
				WakeRetry:        opts.WakeRetry,
				Clock:            clk,
				EvalPolicy:       rc.EvaluatePolicy,
				AcquireLease:     rc.AcquireLease,
				ReleaseLease:     rc.ReleaseLease,
				GetNodePresence:  rc.GetNodePresence,
				SetNodePresence:  rc.SetNodePresence,
				ArchiveNode:      rc.ArchiveNode,
				PublishSignal:    rc.PublishSignal,
			})
			rt.Service = svc

			// Wire core mesh lifecycle callbacks for zero-FK node backfill and Click-to-Wake.
			rc.OnNodeRegister(svc.HandleNodeRegister)
			rc.OnNodeReady(svc.HandleNodeReady)
			rc.SetWakeHook(svc.HandleWakeHook)

			mountComputeRoutes(rc, svc, hosts, opts.SupervisorToken)
			return nil
		},
	}

	return mod, rt, nil
}
