# laravel-go-crypto-compat

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-crypto-compat.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-crypto-compat)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Node.js-compatible `AES-256-GCM` (16-byte IV + `scrypt(secret, "salt", 16384, 8, 1, 32)`), `enc:v1:` plaintext-fallback migration helpers, and secret masking (`••••` + last 4) for [Laravel for Go (`go.laravel.com`)](https://go.laravel.com).

## Installation

```bash
go get github.com/kitze/laravel-go-crypto-compat
```

## Key Features

- **100% Node.js `crypto` wire-format compatibility**: matches `crypto.scryptSync(secret, "salt", 32)` (`N=16384, r=8, p=1`) + `crypto.createCipheriv("aes-256-gcm", key, randomBytes(16))` serialized as `base64(iv):base64(authTag):base64(ciphertext)`.
- **Zero-downtime encryption backfills (`enc:v1:`)**: idempotent `EncryptPrefixed` + `ReadPrefixed` with plaintext fallback detection and optional hook/deduplicated warning log.
- **Safe secret masking**: `MaskSecret` and `MaskStoredSecret` emit `••••` + last 4 characters (or `••••` for short/missing/undecryptable/unencrypted values) so raw ciphertext or credentials are never leaked to browsers.
- **Deterministic audit fingerprinting**: `AuditHash` emits `sha256:<16-hex>` for safe logging.
- **Laravel for Go package integration**: `cryptocompat.New()` auto-reads `ENCRYPTION_SECRET` and registers `*cryptocompat.Cipher` in the service container.

## Usage

### Standalone Encrypt / Decrypt & Migration

```go
package main

import (
	"fmt"
	cryptocompat "github.com/kitze/laravel-go-crypto-compat"
)

func main() {
	c, err := cryptocompat.NewCipher("my-encryption-secret")
	if err != nil {
		panic(err)
	}

	// Encrypt into Node.js-compatible iv:authTag:ciphertext
	raw, _ := c.Encrypt("gho_example_secret_token_9876")
	plain, _ := c.Decrypt(raw)
	fmt.Println(plain)

	// Prefixed encryption with legacy plaintext fallback
	stored, _ := c.EncryptPrefixed("gho_example_secret_token_9876")
	val, wasPlaintext, _ := c.ReadPrefixed(stored, "user_123")
	fmt.Println(val, wasPlaintext) // gho_example_secret_token_9876 false

	// UI-safe masking
	fmt.Println(c.MaskStoredSecret(&stored)) // ••••9876
}
```

### Laravel for Go Integration

```go
package bootstrap

import (
	cryptocompat "github.com/kitze/laravel-go-crypto-compat"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			cryptocompat.New(func(c *cryptocompat.Config) {
				c.RequireSecret = true
			}),
		},
	}
}

// Retrieve inside any handler:
// cipher := cryptocompat.CipherFrom(r.Context())
```

## API Overview

| Symbol | Purpose |
| --- | --- |
| `DeriveKey(secret)` | Cached Node.js `scryptSync(secret, "salt", 32)` key derivation |
| `EncryptWithSecret(plain, secret)` | Encrypt to `base64(iv):base64(authTag):base64(ciphertext)` (16-byte IV) |
| `DecryptWithSecret(enc, secret)` | Verify auth tag and decrypt Node.js-compatible payload |
| `EncryptPrefixed(val, secret)` | Idempotently encrypt with `enc:v1:` prefix |
| `ReadPrefixed(val, secret)` | Decrypt `enc:v1:` value or return legacy plaintext with `wasPlaintext=true` |
| `MaskSecret(plain)` / `MaskStoredSecret(stored, secret)` | Return `••••` + last 4 chars (or `••••` when short/empty/invalid) |
| `AuditHash(val)` | Deterministic non-reversible `sha256:<16-hex>` log fingerprint |
| `NewCipher(secret, opts...)` | Concurrency-safe cipher with custom prefix, salt, and fallback hook |
| `New(configure...)` / `From(ctx)` / `CipherFrom(ctx)` | Laravel for Go `laravel.Package` integration |

## Verification

```bash
go vet ./...
go test -count=1 -race ./...
```

## License

MIT — see [LICENSE](LICENSE).
