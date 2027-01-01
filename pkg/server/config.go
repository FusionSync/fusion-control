// Package server exposes the public embeddable API for running harness-control
// either as a standalone binary (cmd/harness-control) or embedded inside a higher-layer
// Go binary with custom capability modules, routes, migrations, i18n catalogs, and
// console navigation entries.
//
// All internal/control/* packages remain strictly internal; external callers interact
// exclusively with pkg/server and pkg/sdk/*.
package server

import (
	"time"

	"github.com/FusionSync/harness-control/internal/control/config"
)

// Config configures an embedded or standalone harness-control server.
type Config struct {
	ListenAddr     string
	PublicBaseURL  string
	DB             DBConfig
	Redis          RedisConfig
	Auth           AuthConfig
	Relays         RelaySeedConfig
	DERP           DERPConfig
	Modules        ModulesConfig
	CompatPrefixes []string
}

// ModulesConfig configures optional built-in control-plane modules (all disabled by default).
type ModulesConfig struct {
	Compute ComputeModuleConfig
}

// ComputeModuleConfig configures the optional compute module (HARNESS_MODULE_COMPUTE=true).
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

// AuthConfig configures standalone JWT signing, optional API keys, and relay encryption.
type AuthConfig struct {
	JWTSecretFile      string
	JWTSecret          string
	TokenTTL           time.Duration
	RelayCipherKeyFile string
	RelayCipherKey     string
	APIKeysFile        string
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

// DefaultConfig returns a valid Config populated with safe defaults (in-memory SQLite).
func DefaultConfig() Config {
	return fromInternalConfig(config.Defaults())
}

// LoadConfig loads Config from defaults, optional HARNESS_CONTROL_CONFIG JSON file,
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
			TokenTTL:           c.Auth.TokenTTL,
			RelayCipherKeyFile: c.Auth.RelayCipherKeyFile,
			RelayCipherKey:     c.Auth.RelayCipherKey,
			APIKeysFile:        c.Auth.APIKeysFile,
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
	if c.Relays.CredentialTTL <= 0 {
		c.Relays.CredentialTTL = def.Relays.CredentialTTL
	}
	if c.DERP.VerifyMatchMode == "" {
		c.DERP.VerifyMatchMode = def.DERP.VerifyMatchMode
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
			TokenTTL:           c.Auth.TokenTTL,
			RelayCipherKeyFile: c.Auth.RelayCipherKeyFile,
			RelayCipherKey:     c.Auth.RelayCipherKey,
			APIKeysFile:        c.Auth.APIKeysFile,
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
