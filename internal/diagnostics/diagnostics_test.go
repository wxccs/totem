package diagnostics

import (
	"strings"
	"testing"
	"time"

	"github.com/wxccs/totem/internal/secret"
	"github.com/wxccs/totem/internal/settings"
	"github.com/wxccs/totem/internal/vault"
)

func TestGenerateRedactsSecrets(t *testing.T) {
	created := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	v := &vault.Vault{
		Version:   1,
		UpdatedAt: created,
		NextOrder: 3,
		Authenticators: []*vault.Authenticator{
			{
				ID: "a1", Name: "TOTP Account", Issuer: "Google", Type: secret.TypeTOTP,
				Secret: []byte("SUPER-SECRET-OTP-KEY-123456"),
				Digits: 6, Period: 30, Algorithm: "SHA1", CreatedAt: created,
			},
			{
				ID: "a2", Name: "Steam Account", Issuer: "Steam", Type: secret.TypeSteam,
				Secret: []byte("STEAM-SECRET-OTP-KEY"),
				Extras: vault.Extras{Steam: &vault.SteamExtras{
					DeviceID:  "android:00112233",
					SteamData: []byte(`{"shared_secret":"SHARED-SECRET","identity_secret":"IDENTITY-SECRET"}`),
				}},
				Locked: true,
				LockedPayload: &vault.LockedPayload{
					Salt: "c2FsdA==", Nonce: "bm9uY2U=", Ciphertext: "Y2lwaGVy",
				},
			},
		},
	}

	s := settings.Default()
	s.Language = "de"
	s.Steam.PollAction = "notify"

	report := Generate(Input{
		Version:   "1.2.3",
		GoVersion: "go1.27.4",
		OS:        "darwin",
		Arch:      "arm64",
		Settings:  s,
		Vault:     v,
		VaultPath: "/tmp/fake/vault.bin",
		VaultSize: 1234,
	})

	for _, leaked := range []string{
		"SUPER-SECRET-OTP-KEY-123456",
		"STEAM-SECRET-OTP-KEY",
		"SHARED-SECRET",
		"IDENTITY-SECRET",
		"c2FsdA==",
		"Y2lwaGVy",
		"android:00112233",
	} {
		if strings.Contains(report, leaked) {
			t.Errorf("diagnostics report leaked %q:\n%s", leaked, report)
		}
	}

	for _, expected := range []string{
		"Totem 1.2.3",
		"go1.27.4",
		"darwin/arm64",
		"language: de",
		"pollAction: notify",
		"authenticators: 2",
		"totp: 1",
		"steam: 1",
		"locked: 1",
		"vaultSize: 1234",
	} {
		if !strings.Contains(report, expected) {
			t.Errorf("diagnostics report lacks %q:\n%s", expected, report)
		}
	}
}

func TestGenerateWithoutVault(t *testing.T) {
	report := Generate(Input{Version: "dev", GoVersion: "go1.27.4", OS: "linux", Arch: "amd64"})
	if !strings.Contains(report, "vault: not loaded") {
		t.Errorf("missing vault state line:\n%s", report)
	}
}
