// Package cryptocompat provides Node.js-compatible AES-256-GCM encryption
// (16-byte IV with scrypt key derivation), versioned `enc:v1:` plaintext-fallback
// migration helpers, secret masking, and Laravel for Go package integration.
package cryptocompat

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"golang.org/x/crypto/scrypt"
)

const (
	// IVLength is the 16-byte GCM IV/nonce length commonly used by Node.js
	// crypto.randomBytes(16) + crypto.createCipheriv("aes-256-gcm", key, iv).
	IVLength = 16

	// AuthTagLength is the 16-byte AES-GCM authentication tag size.
	AuthTagLength = 16

	// KeyLength is the 32-byte AES-256 key length.
	KeyLength = 32

	// DefaultSalt matches Node.js crypto.scryptSync(secret, "salt", 32).
	DefaultSalt = "salt"

	// DefaultScryptN, DefaultScryptR, DefaultScryptP match Node.js scryptSync defaults.
	DefaultScryptN = 16384
	DefaultScryptR = 8
	DefaultScryptP = 1

	// DefaultPrefix is the versioned ciphertext prefix used for gradual
	// plaintext-to-encrypted column migrations.
	DefaultPrefix = "enc:v1:"

	// MaskedSecret is the placeholder returned when masking secrets.
	MaskedSecret = "••••"

	// DefaultMinMaskLength is the minimum plaintext length required before the
	// trailing 4 characters are revealed in masked output.
	DefaultMinMaskLength = 12

	// DefaultPlaintextLogLimit caps unique row IDs logged by the default
	// plaintext-fallback warning deduplicator to avoid unbounded memory growth.
	DefaultPlaintextLogLimit = 1000

	maxKeyCacheEntries = 64
)

var (
	// ErrEmptySecret is returned when encryption or decryption is attempted
	// without a non-empty secret.
	ErrEmptySecret = errors.New("cryptocompat: encryption secret is required")

	// ErrInvalidFormat is returned when a ciphertext string does not match the
	// expected `base64(iv):base64(authTag):base64(ciphertext)` wire format.
	ErrInvalidFormat = errors.New("cryptocompat: invalid encrypted text format")

	// ErrInvalidAuthTag is returned when the decoded GCM auth tag is not 16 bytes.
	ErrInvalidAuthTag = errors.New("cryptocompat: invalid auth tag length")

	// ErrInvalidIV is returned when the decoded IV is not IVLength (16) bytes.
	ErrInvalidIV = errors.New("cryptocompat: invalid IV length")

	// ErrPlaintextNotAllowed is returned by Cipher.ReadPrefixed when
	// DisablePlaintextFallback is enabled and an unprefixed value is encountered.
	ErrPlaintextNotAllowed = errors.New("cryptocompat: plaintext fallback is disabled")

	// ErrNilCipher is returned when a method is called on a nil or uninitialized *Cipher.
	ErrNilCipher = errors.New("cryptocompat: cipher is nil or uninitialized")
)

type keyFlight struct {
	done chan struct{}
	key  []byte
	err  error
}

var (
	keyCacheMu      sync.Mutex
	keyCache        = make(map[string][]byte)
	keyInFlight     = make(map[string]*keyFlight)
	deriveScryptKey = func(secret, salt []byte) ([]byte, error) {
		return scrypt.Key(secret, salt, DefaultScryptN, DefaultScryptR, DefaultScryptP, KeyLength)
	}
)

// DeriveKey derives a 32-byte AES-256 key matching Node.js
// `crypto.scryptSync(secret, "salt", 32)` (N=16384, r=8, p=1).
// Results are cached in memory by SHA-256 fingerprint for fast repeated calls.
func DeriveKey(secret string) ([]byte, error) {
	return DeriveKeyWithSalt(secret, DefaultSalt)
}

// DeriveKeyWithSalt derives a 32-byte AES-256 key with a custom salt using
// Node.js scrypt defaults (N=16384, r=8, p=1).
func DeriveKeyWithSalt(secret, salt string) ([]byte, error) {
	if secret == "" {
		return nil, ErrEmptySecret
	}
	if salt == "" {
		salt = DefaultSalt
	}

	cacheID := keyCacheFingerprint(secret, salt)
	keyCacheMu.Lock()
	if cached, ok := keyCache[cacheID]; ok && len(cached) == KeyLength {
		out := make([]byte, KeyLength)
		copy(out, cached)
		keyCacheMu.Unlock()
		return out, nil
	}
	if flight, ok := keyInFlight[cacheID]; ok {
		keyCacheMu.Unlock()
		<-flight.done
		if flight.err != nil {
			return nil, flight.err
		}
		out := make([]byte, KeyLength)
		copy(out, flight.key)
		return out, nil
	}
	flight := &keyFlight{done: make(chan struct{})}
	keyInFlight[cacheID] = flight
	deriveFn := deriveScryptKey
	keyCacheMu.Unlock()

	completed := false
	defer func() {
		if !completed {
			flight.err = errors.New("cryptocompat: scrypt key derivation aborted")
			keyCacheMu.Lock()
			delete(keyInFlight, cacheID)
			keyCacheMu.Unlock()
			close(flight.done)
		}
	}()

	key, err := deriveFn([]byte(secret), []byte(salt))
	if err != nil {
		flight.err = fmt.Errorf("cryptocompat: scrypt key derivation failed: %w", err)
		keyCacheMu.Lock()
		delete(keyInFlight, cacheID)
		keyCacheMu.Unlock()
		completed = true
		close(flight.done)
		return nil, flight.err
	}

	stored := make([]byte, KeyLength)
	copy(stored, key)
	flight.key = stored

	keyCacheMu.Lock()
	if len(keyCache) >= maxKeyCacheEntries {
		clear(keyCache)
	}
	keyCache[cacheID] = stored
	delete(keyInFlight, cacheID)
	keyCacheMu.Unlock()
	completed = true
	close(flight.done)

	out := make([]byte, KeyLength)
	copy(out, stored)
	return out, nil
}

func keyCacheFingerprint(secret, salt string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(secret))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(salt))
	return hex.EncodeToString(h.Sum(nil))
}

// EncryptWithSecret encrypts plaintext using Node.js-compatible AES-256-GCM
// with a 16-byte random IV and scrypt-derived key, returning
// `base64(iv):base64(authTag):base64(ciphertext)`.
func EncryptWithSecret(plaintext, secret string) (string, error) {
	key, err := DeriveKey(secret)
	if err != nil {
		return "", err
	}
	return encryptWithKey(plaintext, key)
}

// DecryptWithSecret decrypts a Node.js-compatible
// `base64(iv):base64(authTag):base64(ciphertext)` payload using secret.
func DecryptWithSecret(encryptedText, secret string) (string, error) {
	key, err := DeriveKey(secret)
	if err != nil {
		return "", err
	}
	return decryptWithKey(encryptedText, key)
}

func encryptWithKey(plaintext string, key []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("cryptocompat: new aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, IVLength)
	if err != nil {
		return "", fmt.Errorf("cryptocompat: new gcm: %w", err)
	}
	iv := make([]byte, IVLength)
	if _, err := rand.Read(iv); err != nil {
		return "", fmt.Errorf("cryptocompat: generate iv: %w", err)
	}
	sealed := gcm.Seal(nil, iv, []byte(plaintext), nil)
	if len(sealed) < AuthTagLength {
		return "", errors.New("cryptocompat: unexpected sealed output length")
	}
	ciphertext := sealed[:len(sealed)-AuthTagLength]
	authTag := sealed[len(sealed)-AuthTagLength:]

	return base64.StdEncoding.EncodeToString(iv) + ":" +
		base64.StdEncoding.EncodeToString(authTag) + ":" +
		base64.StdEncoding.EncodeToString(ciphertext), nil
}

func decryptWithKey(encryptedText string, key []byte) (string, error) {
	iv, authTag, ciphertext, err := splitPayload(encryptedText)
	if err != nil {
		return "", err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("cryptocompat: new aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, IVLength)
	if err != nil {
		return "", fmt.Errorf("cryptocompat: new gcm: %w", err)
	}

	combined := make([]byte, 0, len(ciphertext)+len(authTag))
	combined = append(combined, ciphertext...)
	combined = append(combined, authTag...)

	plain, err := gcm.Open(nil, iv, combined, nil)
	if err != nil {
		return "", fmt.Errorf("cryptocompat: decryption failed: %w", err)
	}
	return string(plain), nil
}

func splitPayload(encryptedText string) (iv, authTag, ciphertext []byte, err error) {
	parts := strings.Split(encryptedText, ":")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return nil, nil, nil, ErrInvalidFormat
	}
	iv, err = base64.StdEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("cryptocompat: invalid iv base64: %w", err)
	}
	if len(iv) != IVLength {
		return nil, nil, nil, ErrInvalidIV
	}
	authTag, err = base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("cryptocompat: invalid authTag base64: %w", err)
	}
	if len(authTag) != AuthTagLength {
		return nil, nil, nil, ErrInvalidAuthTag
	}
	if parts[2] != "" {
		ciphertext, err = base64.StdEncoding.DecodeString(parts[2])
		if err != nil {
			return nil, nil, nil, fmt.Errorf("cryptocompat: invalid ciphertext base64: %w", err)
		}
	}
	return iv, authTag, ciphertext, nil
}

// IsEncrypted reports whether text matches the 3-segment
// `base64(iv):base64(authTag):base64(ciphertext)` wire format with a 16-byte
// IV and 16-byte auth tag (with or without the `enc:v1:` prefix).
func IsEncrypted(text string) bool {
	raw := strings.TrimPrefix(text, DefaultPrefix)
	iv, tag, _, err := splitPayload(raw)
	return err == nil && len(iv) == IVLength && len(tag) == AuthTagLength
}

// IsPrefixed reports whether value starts with the versioned `enc:v1:` prefix.
func IsPrefixed(value string) bool {
	return strings.HasPrefix(value, DefaultPrefix)
}

// EncryptPrefixed encrypts value with secret and prepends `enc:v1:`.
// It is idempotent: empty strings return "", and values already prefixed with
// `enc:v1:` are returned unchanged.
func EncryptPrefixed(value, secret string) (string, error) {
	if value == "" || strings.HasPrefix(value, DefaultPrefix) {
		return value, nil
	}
	enc, err := EncryptWithSecret(value, secret)
	if err != nil {
		return "", err
	}
	return DefaultPrefix + enc, nil
}

// ReadPrefixed decrypts an `enc:v1:`-prefixed value or falls back to returning
// an unprefixed legacy plaintext value with wasPlaintext=true so callers can
// perform zero-downtime encryption backfills.
func ReadPrefixed(value, secret string) (plaintext string, wasPlaintext bool, err error) {
	if value == "" {
		return "", false, nil
	}
	if !strings.HasPrefix(value, DefaultPrefix) {
		return value, true, nil
	}
	plain, err := DecryptWithSecret(strings.TrimPrefix(value, DefaultPrefix), secret)
	if err != nil {
		return "", false, err
	}
	return plain, false, nil
}

// MaskSecret masks a plaintext secret as `"••••" + last 4 characters`, or
// `"••••"` when shorter than DefaultMinMaskLength (12 characters). Empty input
// returns "".
func MaskSecret(plaintext string) string {
	if plaintext == "" {
		return ""
	}
	runes := []rune(plaintext)
	if len(runes) < DefaultMinMaskLength {
		return MaskedSecret
	}
	return MaskedSecret + string(runes[len(runes)-4:])
}

// MaskStoredSecret safely masks an encrypted database value (either raw
// `iv:tag:ciphertext` or `enc:v1:`-prefixed) for UI display.
// Returns `"••••" + last 4 characters` of the decrypted plaintext, or `"••••"`
// whenever stored is nil, empty, undecryptable, legacy plaintext, or shorter
// than 12 characters. It never returns raw ciphertext or unencrypted secrets.
func MaskStoredSecret(stored *string, secret string) string {
	if stored == nil || *stored == "" {
		return MaskedSecret
	}
	raw := strings.TrimPrefix(*stored, DefaultPrefix)
	plain, err := DecryptWithSecret(raw, secret)
	if err != nil {
		return MaskedSecret
	}
	runes := []rune(plain)
	if len(runes) < DefaultMinMaskLength {
		return MaskedSecret
	}
	return MaskedSecret + string(runes[len(runes)-4:])
}

// AuditHash returns a deterministic, unsalted `"sha256:<16-hex>"`
// fingerprint suitable for audit logs without exposing high-entropy secrets.
// Returns "" when value is empty.
//
// Security note: AuditHash is unsalted SHA-256 truncated to 64 bits. It is only
// appropriate for high-entropy secrets (e.g. random API keys or tokens). Do NOT
// use AuditHash on low-entropy values (emails, usernames, short IDs, PINs),
// which can be reversed via offline dictionary or rainbow-table lookups; use
// AuditHashWithKey (or Cipher.AuditHash) with a server-side secret key instead.
func AuditHash(value string) string {
	if value == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(value))
	return "sha256:" + hex.EncodeToString(sum[:])[:16]
}

// AuditHashWithKey returns a keyed HMAC-SHA256 `"hmac-sha256:<16-hex>"` audit
// fingerprint bound to key so low-entropy inputs cannot be offline brute-forced
// without possession of key. Returns "" if value or key is empty.
func AuditHashWithKey(key []byte, value string) string {
	if value == "" || len(key) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(value))
	return "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))[:16]
}

// Option configures a Cipher instance.
type Option func(*Cipher)

// WithPrefix overrides the versioned prefix (defaults to "enc:v1:").
func WithPrefix(prefix string) Option {
	return func(c *Cipher) {
		if prefix != "" {
			c.prefix = prefix
		}
	}
}

// WithSalt overrides the scrypt key-derivation salt (defaults to "salt").
func WithSalt(salt string) Option {
	return func(c *Cipher) {
		if salt != "" {
			c.salt = salt
		}
	}
}

// WithMinMaskLength overrides the minimum plaintext length before showing the
// trailing 4 characters (defaults to 12).
func WithMinMaskLength(n int) Option {
	return func(c *Cipher) {
		if n > 4 {
			c.minMaskLength = n
		}
	}
}

// WithPlaintextFallbackHook sets a callback invoked whenever ReadPrefixed reads
// an unprefixed legacy plaintext value (useful for telemetry or lazy re-encryption).
func WithPlaintextFallbackHook(fn func(recordID string)) Option {
	return func(c *Cipher) {
		c.onPlaintextFallback = fn
	}
}

// WithDisablePlaintextFallback disables legacy unprefixed plaintext fallback
// in Cipher.ReadPrefixed, causing unprefixed values to return ErrPlaintextNotAllowed.
func WithDisablePlaintextFallback(disable bool) Option {
	return func(c *Cipher) {
		c.disablePlaintextFallback = disable
	}
}

// WithLogger overrides the structured logger used by default warning/error logs.
func WithLogger(logger *slog.Logger) Option {
	return func(c *Cipher) {
		if logger != nil {
			c.logger = logger
		}
	}
}

// Cipher binds a derived AES-256 key, prefix, and migration hooks for repeated
// encrypt/decrypt/mask operations across a service.
type Cipher struct {
	key                      []byte
	prefix                   string
	salt                     string
	minMaskLength            int
	disablePlaintextFallback bool
	onPlaintextFallback      func(recordID string)
	logger                   *slog.Logger

	plaintextMu       sync.Mutex
	plaintextLogged   map[string]struct{}
	plaintextLogLimit int
}

// NewCipher validates secret, derives the AES-256 key once, and returns a
// concurrency-safe Cipher.
func NewCipher(secret string, opts ...Option) (*Cipher, error) {
	c := &Cipher{
		prefix:            DefaultPrefix,
		salt:              DefaultSalt,
		minMaskLength:     DefaultMinMaskLength,
		logger:            slog.Default(),
		plaintextLogged:   make(map[string]struct{}),
		plaintextLogLimit: DefaultPlaintextLogLimit,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	key, err := DeriveKeyWithSalt(secret, c.salt)
	if err != nil {
		return nil, err
	}
	c.key = key
	return c, nil
}

// Prefix returns the configured versioned prefix (e.g. "enc:v1:"), or "" on a nil receiver.
func (c *Cipher) Prefix() string {
	if c == nil {
		return ""
	}
	return c.prefix
}

// Encrypt encrypts plaintext into `base64(iv):base64(authTag):base64(ciphertext)`.
func (c *Cipher) Encrypt(plaintext string) (string, error) {
	if c == nil || len(c.key) != KeyLength {
		return "", ErrNilCipher
	}
	return encryptWithKey(plaintext, c.key)
}

// Decrypt decrypts a `base64(iv):base64(authTag):base64(ciphertext)` string.
func (c *Cipher) Decrypt(encryptedText string) (string, error) {
	if c == nil || len(c.key) != KeyLength {
		return "", ErrNilCipher
	}
	return decryptWithKey(encryptedText, c.key)
}

// IsPrefixed reports whether value starts with the cipher's configured prefix.
func (c *Cipher) IsPrefixed(value string) bool {
	if c == nil || c.prefix == "" {
		return false
	}
	return strings.HasPrefix(value, c.prefix)
}

// EncryptPrefixed encrypts value and prepends the cipher's prefix.
// Empty values return "" and already-prefixed values are returned unchanged.
func (c *Cipher) EncryptPrefixed(value string) (string, error) {
	if c == nil || len(c.key) != KeyLength {
		return "", ErrNilCipher
	}
	if value == "" || strings.HasPrefix(value, c.prefix) {
		return value, nil
	}
	enc, err := c.Encrypt(value)
	if err != nil {
		return "", err
	}
	return c.prefix + enc, nil
}

// ReadPrefixed decrypts a prefixed value or returns a legacy unprefixed value
// with wasPlaintext=true while firing the plaintext-fallback hook (or logging
// a deduplicated warning once per recordID). When DisablePlaintextFallback is
// enabled, unprefixed values return ErrPlaintextNotAllowed.
func (c *Cipher) ReadPrefixed(value, recordID string) (plaintext string, wasPlaintext bool, err error) {
	if c == nil || len(c.key) != KeyLength {
		return "", false, ErrNilCipher
	}
	if value == "" {
		return "", false, nil
	}
	if !strings.HasPrefix(value, c.prefix) {
		if c.disablePlaintextFallback {
			return "", false, ErrPlaintextNotAllowed
		}
		c.notifyPlaintextFallback(recordID)
		return value, true, nil
	}
	plain, err := c.Decrypt(strings.TrimPrefix(value, c.prefix))
	if err != nil {
		return "", false, err
	}
	return plain, false, nil
}

// ReadPrefixedOrEmpty behaves like ReadPrefixed on an optional pointer, never
// returning an error; on decryption failure it logs only recordID and returns "".
func (c *Cipher) ReadPrefixedOrEmpty(value *string, recordID string) string {
	if c == nil || value == nil || *value == "" {
		return ""
	}
	plain, _, err := c.ReadPrefixed(*value, recordID)
	if err != nil {
		if c.logger != nil {
			c.logger.Error("cryptocompat: secret could not be decrypted; skipping", "recordId", recordID)
		}
		return ""
	}
	return plain
}

// MaskStoredSecret decrypts stored (raw or prefixed) and returns `"••••" + last 4`
// or `"••••"` on nil/empty/error/short/plaintext values.
func (c *Cipher) MaskStoredSecret(stored *string) string {
	if c == nil || stored == nil || *stored == "" {
		return MaskedSecret
	}
	val := *stored
	var (
		plain string
		err   error
	)
	if c.prefix != "" && strings.HasPrefix(val, c.prefix) {
		plain, err = c.Decrypt(strings.TrimPrefix(val, c.prefix))
		if err != nil {
			// Custom prefixes can collide with the opening Base64 characters of
			// a raw ciphertext IV; fall back to authenticating the full value.
			plain, err = c.Decrypt(val)
		}
	} else {
		plain, err = c.Decrypt(val)
	}
	if err != nil {
		return MaskedSecret
	}
	runes := []rune(plain)
	if len(runes) < c.minMaskLength {
		return MaskedSecret
	}
	return MaskedSecret + string(runes[len(runes)-4:])
}

// AuditHash returns a keyed HMAC-SHA256 fingerprint using the cipher's derived key.
// Returns "" on a nil or uninitialized cipher or empty value.
func (c *Cipher) AuditHash(value string) string {
	if c == nil || len(c.key) != KeyLength {
		return ""
	}
	return AuditHashWithKey(c.key, value)
}

func (c *Cipher) notifyPlaintextFallback(recordID string) {
	if c.onPlaintextFallback != nil {
		c.onPlaintextFallback(recordID)
		return
	}
	if recordID == "" {
		recordID = "(unknown record)"
	}
	c.plaintextMu.Lock()
	if _, seen := c.plaintextLogged[recordID]; seen || len(c.plaintextLogged) >= c.plaintextLogLimit {
		c.plaintextMu.Unlock()
		return
	}
	c.plaintextLogged[recordID] = struct{}{}
	logger := c.logger
	c.plaintextMu.Unlock()

	if logger != nil {
		logger.Warn("cryptocompat: value is still plaintext (pre-backfill fallback)", "recordId", recordID)
	}
}
