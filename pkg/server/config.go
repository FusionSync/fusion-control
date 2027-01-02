// Package server exposes the public embeddable API for running fusion-control
// either as a standalone binary (cmd/fusion-control) or embedded inside a higher-layer
// Go binary with custom capability modules, routes, migrations, i18n catalogs, and
// console navigation entries.
//
// All internal/control/* packages remain strictly internal; external callers interact
// exclusively with pkg/server and pkg/sdk/*.
package server

import (
	"time"

	"github.com/FusionSync/fusion-control/internal/control/config"
)

// Config configures an embedded or standalone fusion-control server.
type Config struct {
	ListenAddr     string
	PublicBaseURL  string
	DB             DBConfig
	Redis          RedisConfig
	Auth           AuthConfig
	Relays         RelaySeedConfig
	DERP           DERPConfig
	Webhooks       WebhookConfig
	Modules        ModulesConfig
	CompatPrefixes []string
}

// ModulesConfig configures optional built-in control-plane modules (all disabled by default).
type ModulesConfig struct {
	Compute ComputeModuleConfig
}

// ComputeModuleConfig configures the optional compute module (FUSION_MODULE_COMPUTE=true).
type ComputeModuleConfig struct {
	Enabled             bool
	SupervisorTokenFile string
	SupervisorToken     string
	LeaseTTL            time.Duration
	WakeHoldTTL         time.Duration
	WakeRetryAfter      time.Duration
}

// DBConfig configures PostgreSQL 16 (production) or pure-Go SQLite (dev/tests).
type DBConfig struct {
	Driver string // "postgres" | "sqlite"
	DSN    string
}

// RedisConfig configures optional go-redis/v9 distributed leases, pairing codes, and presence.
type RedisConfig struct {
	URL       string
	Password  string
	DB        int
	KeyPrefix string
}

// ExternalAuthConfig configures third-party token exchange (POST /v1/auth/exchange).
type ExternalAuthConfig struct {
	Mode               string
	Provider           string
	JWKSURL            string
	JWKSCacheTTL       time.Duration
	Issuer             string
	Audience           string
	ClaimSub           string
	ClaimUsername      string
	ClaimName          string
	ClaimEmail         string
	ClaimRole          string
	IntrospectURL      string
	IntrospectAuth     string
	IntrospectAuthFile string
	HTTPTimeout        time.Duration
}

// AuthConfig configures standalone JWT signing, refresh tokens, external auth exchange,
// optional API keys, and relay encryption.
type AuthConfig struct {
	JWTSecretFile      string
	JWTSecret          string
	TicketKeyFile      string
	TokenTTL           time.Duration
	RefreshTokenTTL    time.Duration
	RelayCipherKeyFile string
	RelayCipherKey     string
	APIKeysFile        string
	External           ExternalAuthConfig
}

// RelaySeedConfig optionally seeds relay_endpoints on startup.
type RelaySeedConfig struct {
	DERPURLs       []string
	STUNURLs       []string
	TURNURLs       []string
	TURNSecretFile string
	CredentialTTL  time.Duration
}

// DERPConfig configures the optional POST /internal/derp/verify callback.
type DERPConfig struct {
	VerifyEnabled   bool
	VerifyTokenFile string
	VerifyToken     string
	VerifyMatchMode string // "extra_or_pubkey" (default) | "extra_only"
}

// WebhookConfig configures the async signed webhook dispatcher and static env bootstrap.
type WebhookConfig struct {
	BootstrapURL        string
	BootstrapSecret     string
	BootstrapSecretFile string
	BootstrapEvents     []string
	AllowPrivateCIDRs   []string
	Workers             int
	MaxAttempts         int
	BaseBackoff         time.Duration
	Timeout             time.Duration
}

// DefaultConfig returns a valid Config populated with safe defaults (in-memory SQLite).
func DefaultConfig() Config {
	return fromInternalConfig(config.Defaults())
}

// LoadConfig loads Config from defaults, optional FUSION_CONTROL_CONFIG JSON file,
// and environment variables.
func LoadConfig() (Config, error) {
	c, err := config.Load()
	if err != nil {
		return Config{}, err
	}
	return fromInternalConfig(c), nil
}

// LoadConfigFrom loads Config using a custom environment lookup function (for tests).
func LoadConfigFrom(lookup func(string) (string, bool)) (Config, error) {
	c, err := config.LoadFrom(lookup)
	if err != nil {
		return Config{}, err
	}
	return fromInternalConfig(c), nil
}

func fromInternalConfig(c config.Config) Config {
	return Config{
		ListenAddr:    c.ListenAddr,
		PublicBaseURL: c.PublicBaseURL,
		DB: DBConfig{
			Driver: c.DB.Driver,
			DSN:    c.DB.DSN,
		},
		Redis: RedisConfig{
			URL:       c.Redis.URL,
			Password:  c.Redis.Password,
			DB:        c.Redis.DB,
			KeyPrefix: c.Redis.KeyPrefix,
		},
		Auth: AuthConfig{
			JWTSecretFile:      c.Auth.JWTSecretFile,
			JWTSecret:          c.Auth.JWTSecret,
			TicketKeyFile:      c.Auth.TicketKeyFile,
			TokenTTL:           c.Auth.TokenTTL,
			RefreshTokenTTL:    c.Auth.RefreshTokenTTL,
			RelayCipherKeyFile: c.Auth.RelayCipherKeyFile,
			RelayCipherKey:     c.Auth.RelayCipherKey,
			APIKeysFile:        c.Auth.APIKeysFile,
			External: ExternalAuthConfig{
				Mode:               c.Auth.External.Mode,
				Provider:           c.Auth.External.Provider,
				JWKSURL:            c.Auth.External.JWKSURL,
				JWKSCacheTTL:       c.Auth.External.JWKSCacheTTL,
				Issuer:             c.Auth.External.Issuer,
				Audience:           c.Auth.External.Audience,
				ClaimSub:           c.Auth.External.ClaimSub,
				ClaimUsername:      c.Auth.External.ClaimUsername,
				ClaimName:          c.Auth.External.ClaimName,
				ClaimEmail:         c.Auth.External.ClaimEmail,
				ClaimRole:          c.Auth.External.ClaimRole,
				IntrospectURL:      c.Auth.External.IntrospectURL,
				IntrospectAuth:     c.Auth.External.IntrospectAuth,
				IntrospectAuthFile: c.Auth.External.IntrospectAuthFile,
				HTTPTimeout:        c.Auth.External.HTTPTimeout,
			},
		},
		Relays: RelaySeedConfig{
			DERPURLs:       append([]string(nil), c.Relays.DERPURLs...),
			STUNURLs:       append([]string(nil), c.Relays.STUNURLs...),
			TURNURLs:       append([]string(nil), c.Relays.TURNURLs...),
			TURNSecretFile: c.Relays.TURNSecretFile,
			CredentialTTL:  c.Relays.CredentialTTL,
		},
		DERP: DERPConfig{
			VerifyEnabled:   c.DERP.VerifyEnabled,
			VerifyTokenFile: c.DERP.VerifyTokenFile,
			VerifyToken:     c.DERP.VerifyToken,
			VerifyMatchMode: c.DERP.VerifyMatchMode,
		},
		Webhooks: WebhookConfig{
			BootstrapURL:        c.Webhooks.BootstrapURL,
			BootstrapSecret:     c.Webhooks.BootstrapSecret,
			BootstrapSecretFile: c.Webhooks.BootstrapSecretFile,
			BootstrapEvents:     append([]string(nil), c.Webhooks.BootstrapEvents...),
			AllowPrivateCIDRs:   append([]string(nil), c.Webhooks.AllowPrivateCIDRs...),
			Workers:             c.Webhooks.Workers,
			MaxAttempts:         c.Webhooks.MaxAttempts,
			BaseBackoff:         c.Webhooks.BaseBackoff,
			Timeout:             c.Webhooks.Timeout,
		},
		Modules: ModulesConfig{
			Compute: ComputeModuleConfig{
				Enabled:             c.Modules.Compute.Enabled,
				SupervisorTokenFile: c.Modules.Compute.SupervisorTokenFile,
				SupervisorToken:     c.Modules.Compute.SupervisorToken,
				LeaseTTL:            c.Modules.Compute.LeaseTTL,
				WakeHoldTTL:         c.Modules.Compute.WakeHoldTTL,
				WakeRetryAfter:      c.Modules.Compute.WakeRetryAfter,
			},
		},
		CompatPrefixes: append([]string(nil), c.CompatPrefixes...),
	}
}

func toInternalConfig(c Config) config.Config {
	def := config.Defaults()
	if c.ListenAddr == "" {
		c.ListenAddr = def.ListenAddr
	}
	if c.PublicBaseURL == "" {
		c.PublicBaseURL = def.PublicBaseURL
	}
	if c.DB.Driver == "" && c.DB.DSN == "" {
		c.DB.Driver = def.DB.Driver
		c.DB.DSN = def.DB.DSN
	}
	if c.Auth.TokenTTL <= 0 {
		c.Auth.TokenTTL = def.Auth.TokenTTL
	}
	if c.Auth.RefreshTokenTTL <= 0 {
		c.Auth.RefreshTokenTTL = def.Auth.RefreshTokenTTL
	}
	if c.Auth.External.Mode == "" {
		c.Auth.External.Mode = def.Auth.External.Mode
	}
	if c.Auth.External.Provider == "" {
		c.Auth.External.Provider = def.Auth.External.Provider
	}
	if c.Auth.External.JWKSCacheTTL <= 0 {
		c.Auth.External.JWKSCacheTTL = def.Auth.External.JWKSCacheTTL
	}
	if c.Auth.External.ClaimSub == "" {
		c.Auth.External.ClaimSub = def.Auth.External.ClaimSub
	}
	if c.Auth.External.ClaimUsername == "" {
		c.Auth.External.ClaimUsername = def.Auth.External.ClaimUsername
	}
	if c.Auth.External.ClaimName == "" {
		c.Auth.External.ClaimName = def.Auth.External.ClaimName
	}
	if c.Auth.External.ClaimEmail == "" {
		c.Auth.External.ClaimEmail = def.Auth.External.ClaimEmail
	}
	if c.Auth.External.ClaimRole == "" {
		c.Auth.External.ClaimRole = def.Auth.External.ClaimRole
	}
	if c.Auth.External.HTTPTimeout <= 0 {
		c.Auth.External.HTTPTimeout = def.Auth.External.HTTPTimeout
	}
	if c.Relays.CredentialTTL <= 0 {
		c.Relays.CredentialTTL = def.Relays.CredentialTTL
	}
	if c.DERP.VerifyMatchMode == "" {
		c.DERP.VerifyMatchMode = def.DERP.VerifyMatchMode
	}
	if c.Webhooks.Workers <= 0 {
		c.Webhooks.Workers = def.Webhooks.Workers
	}
	if c.Webhooks.MaxAttempts <= 0 {
		c.Webhooks.MaxAttempts = def.Webhooks.MaxAttempts
	}
	if c.Webhooks.BaseBackoff <= 0 {
		c.Webhooks.BaseBackoff = def.Webhooks.BaseBackoff
	}
	if c.Webhooks.Timeout <= 0 {
		c.Webhooks.Timeout = def.Webhooks.Timeout
	}
	if c.Modules.Compute.LeaseTTL <= 0 {
		c.Modules.Compute.LeaseTTL = def.Modules.Compute.LeaseTTL
	}
	if c.Modules.Compute.WakeHoldTTL <= 0 {
		c.Modules.Compute.WakeHoldTTL = def.Modules.Compute.WakeHoldTTL
	}
	if c.Modules.Compute.WakeRetryAfter <= 0 {
		c.Modules.Compute.WakeRetryAfter = def.Modules.Compute.WakeRetryAfter
	}
	return config.Config{
		ListenAddr:    c.ListenAddr,
		PublicBaseURL: c.PublicBaseURL,
		DB: config.DBConfig{
			Driver: c.DB.Driver,
			DSN:    c.DB.DSN,
		},
		Redis: config.RedisConfig{
			URL:       c.Redis.URL,
			Password:  c.Redis.Password,
			DB:        c.Redis.DB,
			KeyPrefix: c.Redis.KeyPrefix,
		},
		Auth: config.AuthConfig{
			JWTSecretFile:      c.Auth.JWTSecretFile,
			JWTSecret:          c.Auth.JWTSecret,
			TicketKeyFile:      c.Auth.TicketKeyFile,
			TokenTTL:           c.Auth.TokenTTL,
			RefreshTokenTTL:    c.Auth.RefreshTokenTTL,
			RelayCipherKeyFile: c.Auth.RelayCipherKeyFile,
			RelayCipherKey:     c.Auth.RelayCipherKey,
			APIKeysFile:        c.Auth.APIKeysFile,
			External: config.ExternalAuthConfig{
				Mode:               c.Auth.External.Mode,
				Provider:           c.Auth.External.Provider,
				JWKSURL:            c.Auth.External.JWKSURL,
				JWKSCacheTTL:       c.Auth.External.JWKSCacheTTL,
				Issuer:             c.Auth.External.Issuer,
				Audience:           c.Auth.External.Audience,
				ClaimSub:           c.Auth.External.ClaimSub,
				ClaimUsername:      c.Auth.External.ClaimUsername,
				ClaimName:          c.Auth.External.ClaimName,
				ClaimEmail:         c.Auth.External.ClaimEmail,
				ClaimRole:          c.Auth.External.ClaimRole,
				IntrospectURL:      c.Auth.External.IntrospectURL,
				IntrospectAuth:     c.Auth.External.IntrospectAuth,
				IntrospectAuthFile: c.Auth.External.IntrospectAuthFile,
				HTTPTimeout:        c.Auth.External.HTTPTimeout,
			},
		},
		Relays: config.RelaySeedConfig{
			DERPURLs:       append([]string(nil), c.Relays.DERPURLs...),
			STUNURLs:       append([]string(nil), c.Relays.STUNURLs...),
			TURNURLs:       append([]string(nil), c.Relays.TURNURLs...),
			TURNSecretFile: c.Relays.TURNSecretFile,
			CredentialTTL:  c.Relays.CredentialTTL,
		},
		DERP: config.DERPConfig{
			VerifyEnabled:   c.DERP.VerifyEnabled,
			VerifyTokenFile: c.DERP.VerifyTokenFile,
			VerifyToken:     c.DERP.VerifyToken,
			VerifyMatchMode: c.DERP.VerifyMatchMode,
		},
		Webhooks: config.WebhookConfig{
			BootstrapURL:        c.Webhooks.BootstrapURL,
			BootstrapSecret:     c.Webhooks.BootstrapSecret,
			BootstrapSecretFile: c.Webhooks.BootstrapSecretFile,
			BootstrapEvents:     append([]string(nil), c.Webhooks.BootstrapEvents...),
			AllowPrivateCIDRs:   append([]string(nil), c.Webhooks.AllowPrivateCIDRs...),
			Workers:             c.Webhooks.Workers,
			MaxAttempts:         c.Webhooks.MaxAttempts,
			BaseBackoff:         c.Webhooks.BaseBackoff,
			Timeout:             c.Webhooks.Timeout,
		},
		Modules: config.ModulesConfig{
			Compute: config.ComputeModuleConfig{
				Enabled:             c.Modules.Compute.Enabled,
				SupervisorTokenFile: c.Modules.Compute.SupervisorTokenFile,
				SupervisorToken:     c.Modules.Compute.SupervisorToken,
				LeaseTTL:            c.Modules.Compute.LeaseTTL,
				WakeHoldTTL:         c.Modules.Compute.WakeHoldTTL,
				WakeRetryAfter:      c.Modules.Compute.WakeRetryAfter,
			},
		},
		CompatPrefixes: append([]string(nil), c.CompatPrefixes...),
	}
}
