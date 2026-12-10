package cryptocompat

import (
	"context"
	"log/slog"
	"strings"

	laravel "go.laravel.com"
)

const (
	// DefaultEnvKey is the default environment variable name read during
	// Laravel for Go package registration.
	DefaultEnvKey = "ENCRYPTION_SECRET"
)

// Config configures the Laravel for Go cryptocompat package.
type Config struct {
	// Secret overrides the encryption secret read from EnvKey.
	Secret string
	// EnvKey selects the environment variable to read when Secret is empty
	// (defaults to "ENCRYPTION_SECRET").
	EnvKey string
	// Prefix overrides DefaultPrefix ("enc:v1:").
	Prefix string
	// Salt overrides DefaultSalt ("salt").
	Salt string
	// MinMaskLength overrides DefaultMinMaskLength (12).
	MinMaskLength int
	// RequireSecret causes Register to return ErrEmptySecret when no secret is
	// configured instead of deferring failure until Cipher use.
	RequireSecret bool
	// DisablePlaintextFallback rejects unprefixed plaintext values in
	// Cipher.ReadPrefixed with ErrPlaintextNotAllowed.
	DisablePlaintextFallback bool
	// OnPlaintextFallback is an optional callback fired when a legacy unprefixed
	// value is read via Cipher.ReadPrefixed.
	OnPlaintextFallback func(recordID string)
	// Logger overrides slog.Default() for warning/error logs.
	Logger *slog.Logger
}

// Package is the Laravel for Go package wrapper for cryptocompat.
type Package struct {
	configure []func(*Config)
	cfg       Config
	cipher    *Cipher
}

// New creates a new cryptocompat Laravel package.
func New(configure ...func(*Config)) *Package {
	return &Package{configure: configure}
}

// Register installs cryptocompat into a Laravel for Go application.
func (p *Package) Register(app *laravel.Registrar) error {
	cfg := Config{
		EnvKey:        DefaultEnvKey,
		Prefix:        DefaultPrefix,
		Salt:          DefaultSalt,
		MinMaskLength: DefaultMinMaskLength,
	}
	for _, fn := range p.configure {
		if fn != nil {
			fn(&cfg)
		}
	}

	envKey := strings.TrimSpace(cfg.EnvKey)
	if envKey == "" {
		envKey = DefaultEnvKey
	}
	if cfg.Secret == "" {
		cfg.Secret = app.Env().String(envKey, "")
	}
	p.cfg = cfg

	if cfg.Secret != "" {
		c, err := NewCipher(
			cfg.Secret,
			WithPrefix(cfg.Prefix),
			WithSalt(cfg.Salt),
			WithMinMaskLength(cfg.MinMaskLength),
			WithDisablePlaintextFallback(cfg.DisablePlaintextFallback),
			WithPlaintextFallbackHook(cfg.OnPlaintextFallback),
			WithLogger(cfg.Logger),
		)
		if err != nil {
			return err
		}
		p.cipher = c
		app.Services(p.cipher)
	} else if cfg.RequireSecret {
		return ErrEmptySecret
	}

	app.Services(p)
	return nil
}

// Cipher returns the registered *Cipher, or nil when no secret was configured.
func (p *Package) Cipher() *Cipher { return p.cipher }

// Config returns the active package configuration.
func (p *Package) Config() Config { return p.cfg }

// From returns the registered *Package from ctx.
func From(ctx context.Context) *Package {
	return laravel.ServicesOf[*Package](ctx)
}

// CipherFrom returns the registered *Cipher from ctx.
func CipherFrom(ctx context.Context) *Cipher {
	return laravel.ServicesOf[*Cipher](ctx)
}
