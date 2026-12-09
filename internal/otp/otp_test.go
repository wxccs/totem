package otp

import (
	"errors"
	"testing"
)

func TestRFC4226HOTPVectors(t *testing.T) {
	// RFC 4226 Appendix D: secret is ASCII "12345678901234567890", SHA-1.
	secret := []byte("12345678901234567890")
	expected := []string{
		"755224", "287082", "359152", "969429", "338314",
		"254676", "287922", "162583", "399871", "520489",
	}
	cfg := Config{Digits: 6, Algorithm: SHA1}

	for counter, want := range expected {
		got, err := HOTP(secret, uint64(counter), cfg)
		if err != nil {
			t.Fatalf("counter %d: %v", counter, err)
		}
		if got != want {
			t.Errorf("counter %d: got %q, want %q", counter, got, want)
		}
	}
}

func TestRFC6238TOTPVectors(t *testing.T) {
	// RFC 6238 Appendix B. The RFC defines six timestamps and expects
	// eight-digit codes.
	secrets := map[Algorithm][]byte{
		SHA1:   []byte("12345678901234567890"),
		SHA256: []byte("12345678901234567890123456789012"),
		SHA512: []byte("1234567890123456789012345678901234567890123456789012345678901234"),
	}

	tests := []struct {
		seconds int64
		sha1    string
		sha256  string
		sha512  string
	}{
		{59, "94287082", "46119246", "90693936"},
		{1111111109, "07081804", "68084774", "25091201"},
		{1111111111, "14050471", "67062674", "99943326"},
		{1234567890, "89005924", "91819424", "93441116"},
		{2000000000, "69279037", "90698825", "38618901"},
		{20000000000, "65353130", "77737706", "47863826"},
	}

	for _, tt := range tests {
		expected := map[Algorithm]string{
			SHA1:   tt.sha1,
			SHA256: tt.sha256,
			SHA512: tt.sha512,
		}
		for alg, want := range expected {
			got, err := TOTP(secrets[alg], tt.seconds*1000, Config{
				Period: 30, Digits: 8, Algorithm: alg,
			})
			if err != nil {
				t.Fatalf("time %d alg %s: %v", tt.seconds, alg, err)
			}
			if got != want {
				t.Errorf("time %d alg %s: got %q, want %q", tt.seconds, alg, got, want)
			}
		}
	}
}

func TestTOTPHonorsServerTimeDiff(t *testing.T) {
	secret := []byte("12345678901234567890")
	// 29 seconds after the epoch is still counter 0; adding a +2s server
	// offset pushes it to counter 1.
	base, err := TOTP(secret, 59_000, Config{Period: 30, Digits: 6, Algorithm: SHA1})
	if err != nil {
		t.Fatal(err)
	}
	shifted, err := TOTP(secret, 59_000, Config{
		Period: 30, Digits: 6, Algorithm: SHA1, TimeDiffMs: 2_000,
	})
	if err != nil {
		t.Fatal(err)
	}
	want, err := HOTP(secret, 2, Config{Digits: 6, Algorithm: SHA1})
	if err != nil {
		t.Fatal(err)
	}
	if shifted != want {
		t.Errorf("shifted code %q, want counter-2 code %q", shifted, want)
	}
	if base == shifted {
		t.Error("time difference did not change the counter")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Period != 30 || cfg.Digits != 6 || cfg.Algorithm != SHA1 {
		t.Errorf("unexpected defaults: %+v", cfg)
	}
}

func TestParameterErrors(t *testing.T) {
	secret := []byte("12345678901234567890")

	tests := []struct {
		name string
		call func() error
		want error
	}{
		{
			name: "totp digits zero",
			call: func() error {
				_, err := TOTP(secret, 0, Config{Period: 30, Digits: 0, Algorithm: SHA1})
				return err
			},
			want: ErrInvalidDigits,
		},
		{
			name: "hotp digits too large",
			call: func() error {
				_, err := HOTP(secret, 0, Config{Digits: 10, Algorithm: SHA1})
				return err
			},
			want: ErrInvalidDigits,
		},
		{
			name: "totp invalid period",
			call: func() error {
				_, err := TOTP(secret, 0, Config{Period: 0, Digits: 6, Algorithm: SHA1})
				return err
			},
			want: ErrInvalidPeriod,
		},
		{
			name: "unknown algorithm",
			call: func() error {
				_, err := TOTP(secret, 0, Config{Period: 30, Digits: 6, Algorithm: "MD5"})
				return err
			},
			want: ErrUnknownAlgorithm,
		},
		{
			name: "negative timestamp",
			call: func() error {
				_, err := TOTP(secret, -1, Config{Period: 30, Digits: 6, Algorithm: SHA1})
				return err
			},
			want: ErrNegativeTime,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.call()
			if !errors.Is(err, tt.want) {
				t.Errorf("got %v, want %v", err, tt.want)
			}
		})
	}
}

func TestParseAlgorithm(t *testing.T) {
	tests := map[string]Algorithm{
		"HMAC-SHA1":   SHA1,
		"sha1":        SHA1,
		"SHA-1":       SHA1,
		"HMAC-SHA256": SHA256,
		"sha-256":     SHA256,
		"HMAC-SHA512": SHA512,
		" SHA-512 ":   SHA512,
	}
	for input, want := range tests {
		got, err := ParseAlgorithm(input)
		if err != nil {
			t.Errorf("ParseAlgorithm(%q): %v", input, err)
			continue
		}
		if got != want {
			t.Errorf("ParseAlgorithm(%q) = %q, want %q", input, got, want)
		}
	}

	if _, err := ParseAlgorithm("MD5"); !errors.Is(err, ErrUnknownAlgorithm) {
		t.Errorf("expected ErrUnknownAlgorithm, got %v", err)
	}
}

func TestAlgorithmHMACName(t *testing.T) {
	if name := SHA1.HMACName(); name != "HMAC-SHA1" {
		t.Errorf("SHA1.HMACName() = %q", name)
	}
	if name := SHA512.HMACName(); name != "HMAC-SHA512" {
		t.Errorf("SHA512.HMACName() = %q", name)
	}
}
