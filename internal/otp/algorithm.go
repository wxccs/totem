// Package otp implements RFC 4226 HOTP and RFC 6238 TOTP generation plus
// the Steam, Battle.net and Trion output-encoding variants.
package otp

import (
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"
	"strings"
)

// Algorithm identifies the HMAC hash function used by an OTP generator.
type Algorithm string

const (
	// SHA1 selects HMAC-SHA1, the default for TOTP, HOTP and all variants.
	SHA1 Algorithm = "SHA1"
	// SHA256 selects HMAC-SHA256.
	SHA256 Algorithm = "SHA256"
	// SHA512 selects HMAC-SHA512.
	SHA512 Algorithm = "SHA512"
)

// Errors returned for invalid OTP parameters.
var (
	ErrUnknownAlgorithm = errors.New("otp: unknown hash algorithm")
	ErrInvalidDigits    = errors.New("otp: digits must be between 1 and 9")
	ErrInvalidPeriod    = errors.New("otp: period must be positive")
	ErrNegativeTime     = errors.New("otp: timestamp is before the Unix epoch")
)

// hashFunc returns the hash constructor for the algorithm.
func (a Algorithm) hashFunc() (func() hash.Hash, error) {
	switch a {
	case SHA1:
		return sha1.New, nil
	case SHA256:
		return sha256.New, nil
	case SHA512:
		return sha512.New, nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnknownAlgorithm, a)
	}
}

// HMACName returns the WinAuth SecretData HMAC name for the algorithm.
func (a Algorithm) HMACName() string {
	return "HMAC-" + string(a)
}

// ParseAlgorithm parses a SecretData HMAC name such as "HMAC-SHA1",
// "SHA1" or "SHA-1", case-insensitively.
func ParseAlgorithm(name string) (Algorithm, error) {
	normalized := strings.ToUpper(strings.TrimSpace(name))
	normalized = strings.TrimPrefix(normalized, "HMAC-")
	normalized = strings.ReplaceAll(normalized, "-", "")

	switch normalized {
	case string(SHA1):
		return SHA1, nil
	case string(SHA256):
		return SHA256, nil
	case string(SHA512):
		return SHA512, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrUnknownAlgorithm, name)
	}
}
