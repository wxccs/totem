package secret

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"testing"

	"github.com/wxccs/totem/internal/otp"
)

const rfcSecretHex = "3132333435363738393031323334353637383930" // hex of ASCII "12345678901234567890"

func primary(secretHex string, digits int, hmacName string, period int) string {
	return secretHex + "\t" + strconv.Itoa(digits) + "\t" + hmacName + "\t" + strconv.Itoa(period)
}

func hexOf(s string) string {
	return hex.EncodeToString([]byte(s))
}

func TestParseTOTP(t *testing.T) {
	raw := primary(rfcSecretHex, 6, "HMAC-SHA1", 30)

	data, err := Parse(raw, TypeTOTP)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if want := []byte("12345678901234567890"); string(data.Secret) != string(want) {
		t.Errorf("secret = %q, want %q", data.Secret, want)
	}
	if data.Digits != 6 || data.Algorithm != otp.SHA1 || data.Period != 30 {
		t.Errorf("unexpected primary fields: %+v", data)
	}

	formatted, err := Format(data)
	if err != nil {
		t.Fatalf("Format: %v", err)
	}
	if formatted != raw {
		t.Errorf("Format round trip = %q, want %q", formatted, raw)
	}
}

func TestParseHOTP(t *testing.T) {
	raw := primary(rfcSecretHex, 6, "HMAC-SHA1", 30) + "|42"

	data, err := Parse(raw, TypeHOTP)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if data.Counter != 42 {
		t.Errorf("counter = %d, want 42", data.Counter)
	}

	formatted, err := Format(data)
	if err != nil {
		t.Fatalf("Format: %v", err)
	}
	if formatted != raw {
		t.Errorf("Format round trip = %q, want %q", formatted, raw)
	}
}

func TestParseBattleNetFormats(t *testing.T) {
	serial := "US-1234-5678-9012"
	serialHex := hexOf(serial)

	tests := []struct {
		name string
		raw  string
		want string // canonical Format result
	}{
		{
			name: "current two-segment",
			raw:  primary(rfcSecretHex, 8, "HMAC-SHA1", 30) + "|" + serialHex,
			want: primary(rfcSecretHex, 8, "HMAC-SHA1", 30) + "|" + serialHex,
		},
		{
			name: "legacy 2.0 bare string",
			raw:  rfcSecretHex + serialHex,
			want: primary(rfcSecretHex, 8, "HMAC-SHA1", 30) + "|" + serialHex,
		},
		{
			name: "legacy 3.0.6 three segments ignores script",
			raw:  primary(rfcSecretHex, 8, "HMAC-SHA1", 30) + "|ignored-script|" + serialHex,
			want: primary(rfcSecretHex, 8, "HMAC-SHA1", 30) + "|" + serialHex,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := Parse(tt.raw, TypeBattleNet)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if string(data.Serial) != serial {
				t.Errorf("serial = %q, want %q", data.Serial, serial)
			}
			if data.Digits != 8 || data.Algorithm != otp.SHA1 || data.Period != 30 {
				t.Errorf("unexpected defaults: %+v", data)
			}

			formatted, err := Format(data)
			if err != nil {
				t.Fatalf("Format: %v", err)
			}
			if formatted != tt.want {
				t.Errorf("Format = %q, want %q", formatted, tt.want)
			}
		})
	}
}

func TestParseSteamFormats(t *testing.T) {
	serial := "FAKE-SERIAL-0001"
	deviceID := "android:00112233-4455-6677-8899-aabbccddeeff"
	steamJSON := `{"revocation_code":"FAKE-REV-001"}`
	sessionJSON := `{"steamid":"76561190000000000"}`

	t.Run("current five segments", func(t *testing.T) {
		raw := primary(rfcSecretHex, 5, "HMAC-SHA1", 30) + "|" +
			hexOf(serial) + "|" + hexOf(deviceID) + "|" + hexOf(steamJSON) + "|" + hexOf(sessionJSON)

		data, err := Parse(raw, TypeSteam)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if string(data.Serial) != serial || string(data.DeviceID) != deviceID {
			t.Errorf("serial/device = %q/%q", data.Serial, data.DeviceID)
		}
		if string(data.SteamData) != steamJSON || string(data.SessionData) != sessionJSON {
			t.Errorf("steam/session data = %q/%q", data.SteamData, data.SessionData)
		}

		formatted, err := Format(data)
		if err != nil {
			t.Fatalf("Format: %v", err)
		}
		if formatted != raw {
			t.Errorf("Format = %q, want %q", formatted, raw)
		}
	})

	t.Run("legacy plain revocation code", func(t *testing.T) {
		raw := primary(rfcSecretHex, 5, "HMAC-SHA1", 30) + "|" +
			hexOf(serial) + "|" + hexOf(deviceID) + "|FAKE-REVOCATION"

		data, err := Parse(raw, TypeSteam)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if got, want := string(data.SteamData), `{"revocation_code":"FAKE-REVOCATION"}`; got != want {
			t.Errorf("steam data = %q, want %q", got, want)
		}
	})

	t.Run("legacy two-segment revocation code", func(t *testing.T) {
		raw := primary(rfcSecretHex, 5, "HMAC-SHA1", 30) + "|FAKE-REVOCATION"

		data, err := Parse(raw, TypeSteam)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if got, want := string(data.SteamData), `{"revocation_code":"FAKE-REVOCATION"}`; got != want {
			t.Errorf("steam data = %q, want %q", got, want)
		}
	})
}

func TestParseTrionFormats(t *testing.T) {
	secretText := "FAKE-TRION-SECRET-0099"
	secretHex := hexOf(secretText)
	serial := "ABCD1234"
	serialHex := hexOf(serial)
	deviceID := "1234567890ABCDE"
	deviceHex := hexOf(deviceID)

	t.Run("current three segments", func(t *testing.T) {
		raw := primary(secretHex, 6, "HMAC-SHA1", 30) + "|" + serialHex + "|" + deviceHex

		data, err := Parse(raw, TypeTrion)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if string(data.Secret) != secretText {
			t.Errorf("secret = %q, want %q", data.Secret, secretText)
		}
		if string(data.Serial) != serial || string(data.DeviceID) != deviceID {
			t.Errorf("serial/device = %q/%q", data.Serial, data.DeviceID)
		}

		formatted, err := Format(data)
		if err != nil {
			t.Fatalf("Format: %v", err)
		}
		if formatted != raw {
			t.Errorf("Format = %q, want %q", formatted, raw)
		}
	})

	t.Run("legacy 3.0.2 plaintext serial", func(t *testing.T) {
		raw := "AB-CD-EF-0123456789"

		data, err := Parse(raw, TypeTrion)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if string(data.Secret) != raw {
			t.Errorf("secret = %q, want %q", data.Secret, raw)
		}
		if string(data.Serial) != raw {
			t.Errorf("serial = %q, want %q", data.Serial, raw)
		}
		if data.Digits != 6 || data.Algorithm != otp.SHA1 || data.Period != 30 {
			t.Errorf("unexpected defaults: %+v", data)
		}
	})

	t.Run("legacy 3.0.6 four segments", func(t *testing.T) {
		raw := primary(secretHex, 6, "HMAC-SHA1", 30) + "|" + serialHex + "|" + deviceHex + "|ignored"

		data, err := Parse(raw, TypeTrion)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if string(data.Serial) != serial || string(data.DeviceID) != deviceID {
			t.Errorf("serial/device = %q/%q", data.Serial, data.DeviceID)
		}
	})
}

func TestFormatUsesCanonicalFields(t *testing.T) {
	data := &Data{
		Type:      TypeHOTP,
		Secret:    []byte("12345678901234567890"),
		Digits:    6,
		Algorithm: otp.SHA256,
		Period:    30,
		Counter:   7,
	}
	got, err := Format(data)
	if err != nil {
		t.Fatalf("Format: %v", err)
	}
	want := fmt.Sprintf("%s\t6\tHMAC-SHA256\t30|7", rfcSecretHex)
	if got != want {
		t.Errorf("Format = %q, want %q", got, want)
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		typ  Type
	}{
		{"unknown type", primary(rfcSecretHex, 6, "HMAC-SHA1", 30), Type("google")},
		{"missing tab fields", rfcSecretHex, TypeTOTP},
		{"bad secret hex", primary("zz", 6, "HMAC-SHA1", 30), TypeTOTP},
		{"bad digits", primary(rfcSecretHex, 0, "HMAC-SHA1", 30), TypeTOTP},
		{"digits not a number", primary(rfcSecretHex, 6, "HMAC-SHA1", 30) + "\t", TypeTOTP},
		{"bad period", primary(rfcSecretHex, 6, "HMAC-SHA1", 0), TypeTOTP},
		{"unknown hmac", primary(rfcSecretHex, 6, "HMAC-MD5", 30), TypeTOTP},
		{"totp with extension", primary(rfcSecretHex, 6, "HMAC-SHA1", 30) + "|x", TypeTOTP},
		{"hotp missing counter", primary(rfcSecretHex, 6, "HMAC-SHA1", 30), TypeHOTP},
		{"hotp bad counter", primary(rfcSecretHex, 6, "HMAC-SHA1", 30) + "|nope", TypeHOTP},
		{"hotp extra segment", primary(rfcSecretHex, 6, "HMAC-SHA1", 30) + "|1|2", TypeHOTP},
		{"battlenet bad serial hex", primary(rfcSecretHex, 8, "HMAC-SHA1", 30) + "|zz", TypeBattleNet},
		{"battlenet short bare string", "1234", TypeBattleNet},
		{"steam bad serial hex", primary(rfcSecretHex, 5, "HMAC-SHA1", 30) + "|zz|00|00|00", TypeSteam},
		{"trion bad serial hex", primary(rfcSecretHex, 6, "HMAC-SHA1", 30) + "|zz|00", TypeTrion},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Parse(tt.raw, tt.typ); err == nil {
				t.Error("Parse unexpectedly succeeded")
			}
		})
	}
}

func TestFormatErrors(t *testing.T) {
	tests := []struct {
		name string
		data *Data
	}{
		{"unknown type", &Data{Type: Type("google"), Secret: []byte{1}, Digits: 6, Period: 30}},
		{"invalid digits", &Data{Type: TypeTOTP, Secret: []byte{1}, Digits: 0, Period: 30}},
		{"invalid period", &Data{Type: TypeTOTP, Secret: []byte{1}, Digits: 6, Period: 0}},
		{"invalid algorithm", &Data{Type: TypeTOTP, Secret: []byte{1}, Digits: 6, Algorithm: "MD5", Period: 30}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Format(tt.data); err == nil {
				t.Error("Format unexpectedly succeeded")
			}
		})
	}
}

func TestBattleNetRestoreCode(t *testing.T) {
	secret := []byte("12345678901234567890")
	if got := RestoreCode("US-1234-5678-9012", secret); got != "U9DQ1KWKPC" {
		t.Errorf("RestoreCode = %q, want U9DQ1KWKPC", got)
	}
	// Lowercase and hyphen variance must not change the code.
	if got := RestoreCode("us123456789012", secret); got != "U9DQ1KWKPC" {
		t.Errorf("RestoreCode without hyphens = %q", got)
	}
}
