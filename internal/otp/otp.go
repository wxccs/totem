package otp

import (
	"crypto/hmac"
	"encoding/binary"
	"fmt"
)

// Config holds the generation parameters for TOTP and HOTP codes.
type Config struct {
	// Period is the TOTP time step in seconds.
	Period int
	// Digits is the number of decimal digits in the code (1 through 9).
	Digits int
	// Algorithm selects the HMAC hash function.
	Algorithm Algorithm
	// TimeDiffMs is the server time offset applied to Unix timestamps.
	TimeDiffMs int64
}

// DefaultConfig returns the RFC 6238 defaults: 30 seconds, 6 digits, SHA-1.
func DefaultConfig() Config {
	return Config{Period: 30, Digits: 6, Algorithm: SHA1}
}

// TOTP generates an RFC 6238 code for the given Unix timestamp in
// milliseconds, adjusted by cfg.TimeDiffMs.
func TOTP(secret []byte, unixMs int64, cfg Config) (string, error) {
	if cfg.Period <= 0 {
		return "", ErrInvalidPeriod
	}
	counter, err := timeCounter(unixMs, cfg.TimeDiffMs, cfg.Period)
	if err != nil {
		return "", err
	}
	return generateCode(secret, counter, cfg.Digits, cfg.Algorithm, true)
}

// HOTP generates an RFC 4226 code for the given counter. Callers that
// consume counters must increment the persisted value before calling.
func HOTP(secret []byte, counter uint64, cfg Config) (string, error) {
	return generateCode(secret, counter, cfg.Digits, cfg.Algorithm, true)
}

// timeCounter converts a Unix timestamp in milliseconds into the TOTP
// counter after applying the server time offset.
func timeCounter(unixMs, diffMs int64, periodSec int) (uint64, error) {
	total := unixMs + diffMs
	if total < 0 {
		return 0, ErrNegativeTime
	}
	return uint64(total / (int64(periodSec) * 1000)), nil
}

// generateCode produces a decimal OTP code using the dynamic truncation
// result. When mask is false the sign bit is not cleared (Trion variant).
func generateCode(secret []byte, counter uint64, digits int, alg Algorithm, mask bool) (string, error) {
	if digits < 1 || digits > 9 {
		return "", ErrInvalidDigits
	}
	full, err := fullCode(secret, counter, alg, mask)
	if err != nil {
		return "", err
	}
	return decimalCode(full, digits), nil
}

// fullCode computes the dynamic-truncated HMAC value for a counter.
func fullCode(secret []byte, counter uint64, alg Algorithm, mask bool) (uint32, error) {
	newHash, err := alg.hashFunc()
	if err != nil {
		return 0, err
	}

	mac := hmac.New(newHash, secret)
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], counter)
	// hash.Hash.Write never returns an error.
	_, _ = mac.Write(message[:])

	digest := mac.Sum(nil)
	offset := digest[len(digest)-1] & 0x0f
	value := binary.BigEndian.Uint32(digest[offset : offset+4])
	if mask {
		value &= 0x7fffffff
	}
	return value, nil
}

// decimalCode renders a value modulo 10^digits with leading zeroes.
func decimalCode(full uint32, digits int) string {
	modulus := uint32(1)
	for range digits {
		modulus *= 10
	}
	return fmt.Sprintf("%0*d", digits, full%modulus)
}
