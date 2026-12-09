package otp

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type variantFixture struct {
	Name         string `json:"name"`
	Type         string `json:"type"`
	SecretB64    string `json:"secret_b64"`
	UnixMs       int64  `json:"unix_ms"`
	ServerDiffMs int64  `json:"server_time_diff_ms"`
	Expected     string `json:"expected"`
}

func loadVariantFixtures(t *testing.T) []variantFixture {
	t.Helper()

	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "otp_variants.json"))
	if err != nil {
		t.Fatalf("reading fixtures: %v", err)
	}

	var document struct {
		Cases []variantFixture `json:"cases"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatalf("parsing fixtures: %v", err)
	}
	if len(document.Cases) == 0 {
		t.Fatal("fixture file contains no cases")
	}
	return document.Cases
}

func TestVariantsRejectNegativeTime(t *testing.T) {
	secret := []byte("12345678901234567890")

	if _, err := Steam(secret, -1, 0); !errors.Is(err, ErrNegativeTime) {
		t.Errorf("Steam error = %v, want ErrNegativeTime", err)
	}
	if _, err := BattleNet(secret, -1, 0); !errors.Is(err, ErrNegativeTime) {
		t.Errorf("BattleNet error = %v, want ErrNegativeTime", err)
	}
	if _, err := Trion(secret, -1, 0); !errors.Is(err, ErrNegativeTime) {
		t.Errorf("Trion error = %v, want ErrNegativeTime", err)
	}
}

func TestVariantGoldenFixtures(t *testing.T) {
	for _, fixture := range loadVariantFixtures(t) {
		t.Run(fixture.Name, func(t *testing.T) {
			secret, err := base64.StdEncoding.DecodeString(fixture.SecretB64)
			if err != nil {
				t.Fatalf("decoding secret: %v", err)
			}

			var got string
			switch fixture.Type {
			case "steam":
				got, err = Steam(secret, fixture.UnixMs, fixture.ServerDiffMs)
			case "battlenet":
				got, err = BattleNet(secret, fixture.UnixMs, fixture.ServerDiffMs)
			case "trion":
				got, err = Trion(secret, fixture.UnixMs, fixture.ServerDiffMs)
			default:
				t.Fatalf("unknown fixture type %q", fixture.Type)
			}
			if err != nil {
				t.Fatalf("generating code: %v", err)
			}
			if got != fixture.Expected {
				t.Errorf("got %q, want %q", got, fixture.Expected)
			}
		})
	}
}
