package otpauth

import (
	"strings"
	"testing"

	"github.com/wxccs/totem/internal/otp"
	"github.com/wxccs/totem/internal/secret"
)

func TestParseGoogleStyleURI(t *testing.T) {
	raw := "otpauth://totp/Google:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Google&digits=6&period=30&algorithm=SHA1"

	params, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if params.Type != secret.TypeTOTP {
		t.Errorf("type = %q", params.Type)
	}
	if params.Issuer != "Google" || params.Label != "alice@example.com" {
		t.Errorf("issuer/label = %q/%q", params.Issuer, params.Label)
	}
	if string(params.Secret) != "Hello!\xDE\xAD\xBE\xEF" {
		t.Errorf("secret = %x", params.Secret)
	}
	if params.Digits != 6 || params.Period != 30 || params.Algorithm != otp.SHA1 {
		t.Errorf("parameters = %+v", params)
	}
}

func TestParseIssuerFromLabelWhenParameterMissing(t *testing.T) {
	raw := "otpauth://totp/Example%3Abob?secret=JBSWY3DPEHPK3PXP"

	params, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if params.Issuer != "Example" || params.Label != "bob" {
		t.Errorf("issuer/label = %q/%q", params.Issuer, params.Label)
	}
	if params.Digits != 6 || params.Period != 30 {
		t.Errorf("defaults not applied: %+v", params)
	}
}

func TestParseHOTPURI(t *testing.T) {
	raw := "otpauth://hotp/Example:carol?secret=JBSWY3DPEHPK3PXP&counter=42&digits=8&algorithm=SHA256"

	params, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if params.Type != secret.TypeHOTP || params.Counter != 42 {
		t.Errorf("type/counter = %q/%d", params.Type, params.Counter)
	}
	if params.Digits != 8 || params.Algorithm != otp.SHA256 {
		t.Errorf("parameters = %+v", params)
	}
}

func TestParseSanitizesSecret(t *testing.T) {
	raw := "otpauth://totp/Example?secret=jbsw-y3dp%20ehpk3pxp"

	params, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if string(params.Secret) != "Hello!\xDE\xAD\xBE\xEF" {
		t.Errorf("secret = %x", params.Secret)
	}
}

func TestParseErrors(t *testing.T) {
	tests := []string{
		"https://example.com",
		"otpauth://steam/Example?secret=AAAA",
		"otpauth://totp/Example",
		"otpauth://totp/Example?secret=!!!!",
		"otpauth://totp/Example?secret=AAAA&digits=0",
		"otpauth://totp/Example?secret=AAAA&period=-1",
		"otpauth://totp/Example?secret=AAAA&algorithm=MD5",
		"otpauth://hotp/Example?secret=AAAA&counter=-1",
	}
	for _, raw := range tests {
		if _, err := Parse(raw); err == nil {
			t.Errorf("Parse(%q) unexpectedly succeeded", raw)
		}
	}
}

func TestGenerateRoundTrip(t *testing.T) {
	original := &Params{
		Type:      secret.TypeTOTP,
		Label:     "alice@example.com",
		Issuer:    "Google",
		Secret:    []byte("Hello!\xDE\xAD\xBE\xEF"),
		Digits:    6,
		Period:    30,
		Algorithm: otp.SHA1,
		Icon:      "google",
	}

	raw, err := Generate(original)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if !strings.HasPrefix(raw, "otpauth://totp/Google:alice%40example.com?") &&
		!strings.HasPrefix(raw, "otpauth://totp/Google:alice@example.com?") {
		t.Errorf("unexpected generated URI: %s", raw)
	}

	parsed, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse generated: %v", err)
	}
	if parsed.Issuer != original.Issuer || parsed.Label != original.Label {
		t.Errorf("issuer/label round trip = %q/%q", parsed.Issuer, parsed.Label)
	}
	if string(parsed.Secret) != string(original.Secret) {
		t.Errorf("secret round trip = %x", parsed.Secret)
	}
	if parsed.Digits != 6 || parsed.Period != 30 || parsed.Algorithm != otp.SHA1 {
		t.Errorf("parameters round trip = %+v", parsed)
	}
}

func TestParseCollectsUnknownFieldsAsMetadata(t *testing.T) {
	raw := "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&color=blue&image=https%3A%2F%2Fexample.com%2Flogo.png"

	params, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if params.Metadata["color"] != "blue" || params.Metadata["image"] != "https://example.com/logo.png" {
		t.Errorf("metadata = %+v", params.Metadata)
	}
}

func TestParseWithoutUnknownFieldsHasNoMetadata(t *testing.T) {
	raw := "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&digits=6&issuer=Example"

	params, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(params.Metadata) != 0 {
		t.Errorf("metadata = %+v, want none", params.Metadata)
	}
}

func TestGenerateCarriesMetadata(t *testing.T) {
	params := &Params{
		Type:      secret.TypeTOTP,
		Label:     "alice",
		Issuer:    "Example",
		Secret:    []byte("Hello!\xDE\xAD\xBE\xEF"),
		Digits:    6,
		Period:    30,
		Algorithm: otp.SHA1,
		Metadata: map[string]string{
			"color": "blue",
			"image": "https://example.com/logo.png",
		},
	}

	raw, err := Generate(params)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if !strings.Contains(raw, "color=blue") {
		t.Errorf("generated URI lacks metadata: %s", raw)
	}

	parsed, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse generated: %v", err)
	}
	for key, want := range params.Metadata {
		if parsed.Metadata[key] != want {
			t.Errorf("metadata[%q] = %q, want %q", key, parsed.Metadata[key], want)
		}
	}
}

func TestGenerateIgnoresReservedMetadataKeys(t *testing.T) {
	params := &Params{
		Type:      secret.TypeTOTP,
		Label:     "alice",
		Issuer:    "Example",
		Secret:    []byte("Hello!\xDE\xAD\xBE\xEF"),
		Digits:    6,
		Period:    30,
		Algorithm: otp.SHA1,
		Metadata:  map[string]string{"digits": "8", "secret": "AAAA", "counter": "9"},
	}

	raw, err := Generate(params)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	parsed, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse generated: %v", err)
	}
	if parsed.Digits != 6 || parsed.Counter != 0 {
		t.Errorf("reserved metadata overrode structured fields: %+v", parsed)
	}
	if string(parsed.Secret) != string(params.Secret) {
		t.Errorf("secret = %x, want %x", parsed.Secret, params.Secret)
	}
}

func TestGenerateHOTP(t *testing.T) {
	params := &Params{
		Type:      secret.TypeHOTP,
		Label:     "carol",
		Issuer:    "Example",
		Secret:    []byte("12345678901234567890"),
		Digits:    8,
		Period:    30,
		Algorithm: otp.SHA256,
		Counter:   7,
	}
	raw, err := Generate(params)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	parsed, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse generated: %v", err)
	}
	if parsed.Counter != 7 || parsed.Type != secret.TypeHOTP {
		t.Errorf("counter/type = %d/%q", parsed.Counter, parsed.Type)
	}
}
