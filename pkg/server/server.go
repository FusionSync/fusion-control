package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/FusionSync/fusion-control/internal/control/api"
	"github.com/FusionSync/fusion-control/internal/control/auth"
	"github.com/FusionSync/fusion-control/internal/control/config"
	ctli18n "github.com/FusionSync/fusion-control/internal/control/i18n"
	"github.com/FusionSync/fusion-control/internal/control/ice"
	"github.com/FusionSync/fusion-control/internal/control/lease"
	"github.com/FusionSync/fusion-control/internal/control/mesh"
	"github.com/FusionSync/fusion-control/internal/control/policy"
	ctlsignal "github.com/FusionSync/fusion-control/internal/control/signal"
	"github.com/FusionSync/fusion-control/internal/control/store"
	"github.com/FusionSync/fusion-control/internal/pkg/clock"
	"github.com/FusionSync/fusion-control/internal/pkg/lifecycle"
)

var validModuleNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)

// Option configures a Server constructed via New.
type Option func(*options)

type options struct {
	logger *slog.Logger
}

// WithLogger injects a structured logger used by Server lifecycle methods.
func WithLogger(logger *slog.Logger) Option {
	return func(o *options) {
		if logger != nil {
			o.logger = logger
		}
	}
}

// Server wraps the fully wired L1 connectivity control plane and supports in-process
// module registration before serving traffic.
type Server struct {
	cfg           config.Config
	logger        *slog.Logger
	db            *store.DB
	redisMgr      *lease.RedisManager
	leaseStore    lease.Store
	presenceStore lease.PresenceStore
	authSvc       *auth.Service
	iceSvc        *ice.Service
	policyEngine  *policy.Engine
	i18nCatalog   *ctli18n.Catalog
	sigHub        *ctlsignal.Hub
	meshSvc       *mesh.Service
	apiSrv        *api.Server

	modMu   sync.Mutex
	modules map[string]bool
	closed  bool
}

// New constructs and initializes a fusion-control Server (DB + core 5-table goose migrations,
// optional Redis, Auth, DERP/ICE relays, domain-agnostic Policy Engine, Signaling Hub, Mesh
// service, and Gin HTTP router). Call Close() when done.
func New(ctx context.Context, cfg Config, opts ...Option) (*Server, error) {
	o := options{
		logger: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}

	icfg := toInternalConfig(cfg)
	if err := config.Validate(icfg); err != nil {
		return nil, err
	}

	clk := clock.Real()

	// 1. Database (PostgreSQL 16 primary / pure-Go SQLite dev/tests) + 5-table goose migrations.
	db, err := store.Open(ctx, store.DBConfig{
		Driver: icfg.DB.Driver,
		DSN:    icfg.DB.DSN,
	})
	if err != nil {
		return nil, fmt.Errorf("server: init db: %w", err)
	}

	// 2. Lease, Presence & Pairing stores (go-redis/v9 when REDIS_URL is set, else in-memory).
	memPresence := lease.NewMemoryPresence(clk)
	var (
		leaseStore    lease.Store         = lease.NewMemoryStore(clk)
		presenceStore lease.PresenceStore = memPresence
		pairingStore  lease.PairingStore  = memPresence
		redisMgr      *lease.RedisManager
	)
	if strings.TrimSpace(icfg.Redis.URL) != "" {
		redisMgr, err = lease.NewRedisManager(lease.RedisConfig{
			URL:       icfg.Redis.URL,
			Password:  icfg.Redis.Password,
			DB:        icfg.Redis.DB,
			KeyPrefix: icfg.Redis.KeyPrefix,
			Clock:     clk,
		})
		if err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("server: init redis: %w", err)
		}
		pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		pingErr := redisMgr.Ping(pingCtx)
		cancel()
		if pingErr != nil {
			_ = redisMgr.Close()
			_ = db.Close()
			return nil, fmt.Errorf("server: ping redis: %w", pingErr)
		}
		leaseStore = redisMgr
		presenceStore = redisMgr
		pairingStore = redisMgr
	}

	// 3. Auth & Users service (bcrypt + golang-jwt/jwt/v5 + refresh/device/preauth/external exchange).
	jwtSecret := loadSecretBytes(icfg.Auth.JWTSecretFile, icfg.Auth.JWTSecret)
	introspectAuth := string(loadSecretBytes(icfg.Auth.External.IntrospectAuthFile, icfg.Auth.External.IntrospectAuth))
	authSvc, err := auth.NewService(auth.Config{
		DB:              db.GORM,
		JWTSecret:       jwtSecret,
		TokenTTL:        icfg.Auth.TokenTTL,
		RefreshTokenTTL: icfg.Auth.RefreshTokenTTL,
		PublicBaseURL:   icfg.PublicBaseURL,
		Pairing:         pairingStore,
		Clock:           clk,
		External: auth.ExternalConfig{
			Mode:           icfg.Auth.External.Mode,
			Provider:       icfg.Auth.External.Provider,
			JWKSURL:        icfg.Auth.External.JWKSURL,
			JWKSCacheTTL:   icfg.Auth.External.JWKSCacheTTL,
			Issuer:         icfg.Auth.External.Issuer,
			Audience:       icfg.Auth.External.Audience,
			ClaimSub:       icfg.Auth.External.ClaimSub,
			ClaimUsername:  icfg.Auth.External.ClaimUsername,
			ClaimName:      icfg.Auth.External.ClaimName,
			ClaimEmail:     icfg.Auth.External.ClaimEmail,
			ClaimRole:      icfg.Auth.External.ClaimRole,
			IntrospectURL:  icfg.Auth.External.IntrospectURL,
			IntrospectAuth: introspectAuth,
			HTTPTimeout:    icfg.Auth.External.HTTPTimeout,
		},
	})
	if err != nil {
		cleanupStores(db, redisMgr)
		return nil, fmt.Errorf("server: init auth: %w", err)
	}
	if icfg.Auth.APIKeysFile != "" {
		if err := authSvc.LoadAPIKeysFile(ctx, icfg.Auth.APIKeysFile); err != nil {
			cleanupStores(db, redisMgr)
			return nil, fmt.Errorf("server: load api keys file: %w", err)
		}
	}

	// 4. Relay & ICE service (DERP primary + STUN/TURN from relay_endpoints).
	relayKey := loadSecretBytes(icfg.Auth.RelayCipherKeyFile, icfg.Auth.RelayCipherKey)
	cipher, err := store.NewAuthConfigCipher(relayKey)
	if err != nil {
		cleanupStores(db, redisMgr)
		return nil, fmt.Errorf("server: init relay cipher: %w", err)
	}
	iceSvc, err := ice.NewService(db.GORM, cipher, icfg.Relays.CredentialTTL, clk)
	if err != nil {
		cleanupStores(db, redisMgr)
		return nil, fmt.Errorf("server: init ice: %w", err)
	}
	turnSecret := string(loadSecretBytes(icfg.Relays.TURNSecretFile, ""))
	if err := iceSvc.SeedFromEnv(ctx, icfg.Relays.DERPURLs, icfg.Relays.STUNURLs, icfg.Relays.TURNURLs, turnSecret); err != nil {
		cleanupStores(db, redisMgr)
		return nil, fmt.Errorf("server: seed relays: %w", err)
	}

	// 5. Pure domain-agnostic Policy Engine + Capability Registry + Ed25519 Ticket Signer + i18n Catalog.
	ticketSigner, err := policy.NewTicketSigner(nil, nil, clk)
	if err != nil {
		cleanupStores(db, redisMgr)
		return nil, fmt.Errorf("server: init policy ticket signer: %w", err)
	}
	policyEngine := policy.NewEngine(db.GORM, policy.NewRegistry(), ticketSigner, clk)
	i18nCatalog := ctli18n.NewCatalog()

	// 6. gorilla/websocket Signaling Hub (with optional Redis Pub/Sub cross-replica fan-out).
	wsURL := strings.Replace(icfg.PublicBaseURL, "https://", "wss://", 1)
	wsURL = strings.Replace(wsURL, "http://", "ws://", 1)
	wsURL = strings.TrimRight(wsURL, "/") + "/v1/signal/ws"
	sigHub, err := ctlsignal.NewHub(wsURL, jwtSecret, clk)
	if err != nil {
		cleanupStores(db, redisMgr)
		return nil, fmt.Errorf("server: init signal hub: %w", err)
	}
	if redisMgr != nil {
		if err := sigHub.AttachRedis(ctx, redisMgr.Client(), icfg.Redis.KeyPrefix); err != nil {
			sigHub.Close()
			cleanupStores(db, redisMgr)
			return nil, fmt.Errorf("server: attach signal hub redis: %w", err)
		}
	}

	// 7. Core L1 Mesh module registers its own "mesh" capability catalog & DomainHandler.
	meshSvc := mesh.NewService(db.GORM, presenceStore, policyEngine, sigHub, clk)
	if err := meshSvc.RegisterPolicy(policyEngine); err != nil {
		cleanupStores(db, redisMgr)
		return nil, fmt.Errorf("server: register mesh policy module: %w", err)
	}

	// 8. Gin API Server.
	derpVerifyToken := string(loadSecretBytes(icfg.DERP.VerifyTokenFile, icfg.DERP.VerifyToken))
	apiSrv := api.NewServer(api.Deps{
		Auth:              authSvc,
		Mesh:              meshSvc,
		ICE:               iceSvc,
		Policy:            policyEngine,
		Signal:            sigHub,
		I18n:              i18nCatalog,
		CompatPrefixes:    icfg.CompatPrefixes,
		DERPVerifyEnabled: icfg.DERP.VerifyEnabled,
		DERPVerifyToken:   derpVerifyToken,
		DERPVerifyMode:    icfg.DERP.VerifyMatchMode,
		Readiness: func(rctx context.Context) error {
			if err := db.Ping(rctx); err != nil {
				return err
			}
			if redisMgr != nil {
				if err := redisMgr.Ping(rctx); err != nil {
					return err
				}
			}
			return nil
		},
	})

	return &Server{
		cfg:           icfg,
		logger:        o.logger,
		db:            db,
		redisMgr:      redisMgr,
		leaseStore:    leaseStore,
		presenceStore: presenceStore,
		authSvc:       authSvc,
		iceSvc:        iceSvc,
		policyEngine:  policyEngine,
		i18nCatalog:   i18nCatalog,
		sigHub:        sigHub,
		meshSvc:       meshSvc,
		apiSrv:        apiSrv,
		modules:       make(map[string]bool),
	}, nil
}

// RegisterModule installs an embedded in-process capability module into Server.
// Order of execution:
//  1. Module goose migrations (isolated version table)
//  2. Policy domain capabilities + DomainHandler
//  3. Localized i18n message catalogs
//  4. Custom policy resource ownership checkers
//  5. Console navigation entries + /console/ext/<name>/* HTTP handler
//  6. Extra Gin routes and mesh lifecycle hooks via MountRoutes
func (s *Server) RegisterModule(ctx context.Context, mod Module) error {
	name := strings.ToLower(strings.TrimSpace(mod.Name))
	if !validModuleNameRe.MatchString(name) {
		return fmt.Errorf("server: invalid module name %q (must match %s)", mod.Name, validModuleNameRe.String())
	}

	s.modMu.Lock()
	if s.modules[name] {
		s.modMu.Unlock()
		return fmt.Errorf("server: module %q already registered", name)
	}
	s.modules[name] = true
	s.modMu.Unlock()

	// 1. Module migrations (isolated goose version table)
	if mod.Migrations != nil {
		tableName := strings.TrimSpace(mod.Migrations.TableName)
		if tableName == "" {
			tableName = "goose_db_version_" + strings.ReplaceAll(name, "-", "_")
		}
		if err := s.db.MigrateFS(ctx, tableName, mod.Migrations.Postgres, mod.Migrations.SQLite); err != nil {
			return fmt.Errorf("server: module %q migrations: %w", name, err)
		}
	}

	// 2. Policy domain & DomainHandler
	if mod.Policy != nil {
		dc := toInternalDomainCapabilities(mod.Policy.Capabilities)
		var handler policy.DomainHandler
		if mod.Policy.Handler != nil {
			handler = &domainHandlerAdapter{h: mod.Policy.Handler}
		}
		if err := s.policyEngine.RegisterModule(dc, handler); err != nil {
			return fmt.Errorf("server: module %q policy: %w", name, err)
		}
	}

	// 3. Localized i18n catalogs
	if mod.I18n != nil {
		if mod.I18n.FS != nil && len(mod.I18n.Files) > 0 {
			if err := s.i18nCatalog.RegisterLocaleFS(mod.I18n.FS, mod.I18n.Files); err != nil {
				return fmt.Errorf("server: module %q i18n fs: %w", name, err)
			}
		}
		for locale, msgs := range mod.I18n.Messages {
			if err := s.i18nCatalog.RegisterMessages(locale, msgs); err != nil {
				return fmt.Errorf("server: module %q i18n messages (%s): %w", name, locale, err)
			}
		}
	}

	// 4. Custom policy resource ownership checkers
	for resType, fn := range mod.ResourceOwnerCheckers {
		checker := fn
		s.apiSrv.RegisterResourceOwnerChecker(resType, func(rctx context.Context, p auth.Principal, resourceID string) (bool, error) {
			return checker(rctx, fromInternalPrincipal(p), resourceID)
		})
	}

	// 5. Console nav entries and optional /console/ext/<name>/* handler
	if len(mod.ConsoleNav) > 0 {
		navs := make([]ConsoleNavEntry, len(mod.ConsoleNav))
		for i, entry := range mod.ConsoleNav {
			if strings.TrimSpace(entry.Module) == "" {
				entry.Module = name
			}
			if strings.TrimSpace(entry.Path) == "" {
				entry.Path = "/console/ext/" + name + "/"
			}
			navs[i] = entry
		}
		s.apiSrv.RegisterConsoleNav(navs...)
	}
	if mod.ConsoleHandler != nil {
		s.apiSrv.RegisterConsoleExtensionHandler(name, mod.ConsoleHandler)
	} else if mod.ConsoleFS != nil {
		s.apiSrv.RegisterConsoleExtensionHandler(name, http.FileServer(http.FS(mod.ConsoleFS)))
	}

	// 6. Extra Gin routes and mesh lifecycle hooks
	if mod.MountRoutes != nil {
		rc := RouteContext{
			Public: s.apiSrv.PublicV1Group(),
			Authed: s.apiSrv.AuthedV1Group(),
			Admin:  s.apiSrv.AdminV1Group(),
			Engine: s.apiSrv.Engine(),
			DB:     s.db.GORM,
			SQLDB:  s.db.SQL,
			Driver: s.db.Driver,
			Principal: func(c *gin.Context) (Principal, bool) {
				p, ok := api.PrincipalFromContext(c)
				if !ok {
					return Principal{}, false
				}
				return fromInternalPrincipal(p), true
			},
			WriteError:          api.WriteError,
			WriteLocalizedError: api.WriteLocalizedError,
			EvaluatePolicy: func(ectx context.Context, req EvalRequest) (EvalDecision, error) {
				dec, err := s.policyEngine.Evaluate(ectx, toInternalEvalRequest(req))
				if err != nil {
					return EvalDecision{}, err
				}
				return fromInternalEvalDecision(dec), nil
			},
			ResolveNode: func(rctx context.Context, identifier string) (NodeSummary, error) {
				n, err := s.meshSvc.ResolveNode(rctx, identifier)
				if err != nil {
					return NodeSummary{}, err
				}
				return toNodeSummary(n), nil
			},
			GetNodePresence: func(pctx context.Context, nodeID uuid.UUID) NodePresence {
				st := s.meshSvc.GetPresence(pctx, nodeID)
				return NodePresence{
					Presence:   st.Presence,
					BootID:     st.BootID,
					Endpoints:  append([]string(nil), st.Endpoints...),
					LastSeenAt: st.LastSeenAt,
				}
			},
			SetNodePresence: func(rctx context.Context, nodeID uuid.UUID, presence, bootID string) error {
				return s.meshSvc.SetPresence(rctx, nodeID, presence, bootID)
			},
			ArchiveNode: func(actx context.Context, actorID uuid.UUID, isAdmin bool, nodeID uuid.UUID) error {
				_, err := s.meshSvc.ArchiveNode(actx, actorID, isAdmin, nodeID)
				return err
			},
			PublishSignal: func(sctx context.Context, nodeID uuid.UUID, env SignalEnvelope) error {
				return s.sigHub.Publish(sctx, nodeID, ctlsignal.Envelope{
					From:         env.From,
					To:           env.To,
					TargetBootID: env.TargetBootID,
					Kind:         env.Kind,
					Payload:      env.Payload,
					CreatedAt:    env.CreatedAt,
				})
			},
			OnNodeRegister: func(fn func(ctx context.Context, node NodeSummary, extra map[string]any)) {
				s.meshSvc.OnRegister(func(rctx context.Context, ev mesh.OnRegisterEvent) {
					fn(rctx, toNodeSummary(ev.Node), ev.Extra)
				})
			},
			OnNodeReady: func(fn func(ctx context.Context, nodeID, ownerID uuid.UUID, bootID string)) {
				s.meshSvc.OnReady(func(rctx context.Context, ev mesh.ReadyEvent) {
					fn(rctx, ev.NodeID, ev.OwnerID, ev.BootID)
				})
			},
			OnNodeArchive: func(fn func(ctx context.Context, node NodeSummary)) {
				s.meshSvc.SetOnArchive(func(rctx context.Context, n store.Node) {
					fn(rctx, toNodeSummary(n))
				})
			},
			SetWakeHook: func(fn WakeHook) {
				s.meshSvc.SetWakeHook(func(wctx context.Context, target store.Node, env ctlsignal.Envelope) (mesh.WakeResult, error) {
					res, err := fn(wctx, toNodeSummary(target), SignalEnvelope{
						From:         env.From,
						To:           env.To,
						TargetBootID: env.TargetBootID,
						Kind:         env.Kind,
						Payload:      env.Payload,
						CreatedAt:    env.CreatedAt,
					})
					return mesh.WakeResult{
						Handled:    res.Handled,
						Waking:     res.Waking,
						RetryAfter: res.RetryAfter,
						Rejected:   res.Rejected,
						Reason:     res.Reason,
					}, err
				})
			},
			AcquireLease: func(lctx context.Context, key, owner string, ttl time.Duration) (int64, bool, error) {
				rec, err := s.leaseStore.Acquire(lctx, key, owner, ttl)
				if err != nil {
					if errors.Is(err, lease.ErrHeld) {
						return 0, false, nil
					}
					return 0, false, err
				}
				return int64(rec.Epoch), true, nil
			},
			RenewLease: func(lctx context.Context, key, owner string, epoch int64, ttl time.Duration) (bool, error) {
				_, err := s.leaseStore.Renew(lctx, lease.Lease{
					Key:    key,
					Holder: owner,
					Epoch:  lease.Epoch(epoch),
				}, ttl)
				if err != nil {
					if errors.Is(err, lease.ErrNotHolder) || errors.Is(err, lease.ErrStaleEpoch) {
						return false, nil
					}
					return false, err
				}
				return true, nil
			},
			ReleaseLease: func(lctx context.Context, key, owner string, epoch int64) error {
				return s.leaseStore.Release(lctx, lease.Lease{
					Key:    key,
					Holder: owner,
					Epoch:  lease.Epoch(epoch),
				})
			},
		}
		if err := mod.MountRoutes(rc); err != nil {
			return fmt.Errorf("server: module %q mount routes: %w", name, err)
		}
	}

	s.logger.Info("registered embedded module", "module", name)
	return nil
}

// Handler returns the http.Handler serving all core and module routes.
func (s *Server) Handler() http.Handler { return s.apiSrv.Handler() }

// Engine returns the underlying *gin.Engine.
func (s *Server) Engine() *gin.Engine { return s.apiSrv.Engine() }

// SetPublicWSURL updates the WebSocket signaling URL advertised in mesh register/token responses.
// Useful when binding to an ephemeral port (e.g. in tests or behind a dynamic reverse proxy).
func (s *Server) SetPublicWSURL(wsURL string) {
	if s.sigHub != nil {
		s.sigHub.SetPublicWSURL(wsURL)
	}
}

// Run starts the HTTP server on cfg.ListenAddr and blocks until ctx is canceled,
// then performs graceful HTTP shutdown.
func (s *Server) Run(ctx context.Context) error {
	httpServer := &http.Server{
		Addr:              s.cfg.ListenAddr,
		Handler:           s.apiSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	grp := lifecycle.NewGroup()
	grp.Add(&httpComponent{server: httpServer, logger: s.logger})
	s.logger.Info("starting fusion-control",
		"listen", s.cfg.ListenAddr,
		"db", s.db.Driver,
		"redis", s.redisMgr != nil,
		"compat", s.cfg.CompatPrefixes,
		"derpVerify", s.cfg.DERP.VerifyEnabled,
	)
	return grp.Run(ctx)
}

// Close releases database and optional Redis connections.
func (s *Server) Close() error {
	s.modMu.Lock()
	if s.closed {
		s.modMu.Unlock()
		return nil
	}
	s.closed = true
	s.modMu.Unlock()

	var firstErr error
	if s.sigHub != nil {
		s.sigHub.Close()
	}
	if s.redisMgr != nil {
		if err := s.redisMgr.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.db != nil {
		if err := s.db.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func toNodeSummary(n store.Node) NodeSummary {
	return NodeSummary{
		ID:          n.ID,
		DeviceNetID: n.DeviceNetID,
		OwnerID:     n.OwnerID,
		DisplayName: n.DisplayName,
		Status:      n.Status,
		Extra:       n.ExtraMap(),
	}
}

func cleanupStores(db *store.DB, redisMgr *lease.RedisManager) {
	if redisMgr != nil {
		_ = redisMgr.Close()
	}
	if db != nil {
		_ = db.Close()
	}
}

func loadSecretBytes(filePath, raw string) []byte {
	if p := strings.TrimSpace(filePath); p != "" {
		if data, err := os.ReadFile(p); err == nil {
			if s := strings.TrimSpace(string(data)); s != "" {
				return []byte(s)
			}
		}
	}
	if s := strings.TrimSpace(raw); s != "" {
		return []byte(s)
	}
	return nil
}

type httpComponent struct {
	server *http.Server
	logger *slog.Logger
}

func (h *httpComponent) Name() string { return "http-server" }
func (h *httpComponent) Start(_ context.Context) error {
	go func() {
		if err := h.server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			h.logger.Error("http server error", "err", err)
		}
	}()
	return nil
}
func (h *httpComponent) Stop(ctx context.Context) error {
	return h.server.Shutdown(ctx)
}
