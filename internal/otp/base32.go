package otp

import (
	"encoding/base32"
	"strings"
	"unicode"
)

var base32NoPadding = base32.StdEncoding.WithPadding(base32.NoPadding)

// EncodeBase32 encodes data as RFC 4648 Base32 without padding.
func EncodeBase32(data []byte) string {
	return base32NoPadding.EncodeToString(data)
}

// DecodeBase32 decodes RFC 4648 Base32 input. Whitespace and hyphens are
// ignored, lowercase input is accepted, trailing padding is stripped and
// residual bits that do not form a byte are discarded. Illegal characters
// return an error.
func DecodeBase32(input string) ([]byte, error) {
	sanitized := strings.Map(func(r rune) rune {
		if r == '-' || unicode.IsSpace(r) {
			return -1
		}
		return unicode.ToUpper(r)
	}, input)
	sanitized = strings.TrimRight(sanitized, "=")
	return base32NoPadding.DecodeString(sanitized)
}
