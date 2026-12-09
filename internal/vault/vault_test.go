package vault

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/wxccs/totem/internal/crypto"
	"github.com/wxccs/totem/internal/secret"
)

func testParams() crypto.Argon2Params {
	return crypto.Argon2Params{MemoryKiB: 1024, Iterations: 2, Parallelism: 1}
}

func fixedTime() time.Time {
	return time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
}

func sampleVault() *Vault {
	created := fixedTime()
	steamData := json.RawMessage(`{"revocation_code":"FAKE-REV-001"}`)
	sessionData := json.RawMessage(`{"steamid":"76561190000000000"}`)

	return &Vault{
		Version:   1,
		UpdatedAt: created,
		NextOrder: 3,
		Authenticators: []*Authenticator{
			{
				ID:          "11111111-1111-4111-8111-111111111111",
				Order:       0,
				Name:        "Example TOTP",
				Issuer:      "Example",
				Type:        secret.TypeTOTP,
				Secret:      []byte("12345678901234567890"),
				Digits:      6,
				Period:      30,
				Algorithm:   "SHA1",
				AutoRefresh: true,
				CopyOnCode:  false,
				Icon:        Icon{Kind: "preset", Value: "example"},
				Metadata:    map[string]string{"color": "blue"},
				Hotkey: &Hotkey{
					Key:    "K",
					Mods:   []string{"ctrl", "alt"},
					Action: "copy",
				},
				CreatedAt: created,
				UpdatedAt: created,
			},
			{
				ID:        "22222222-2222-4222-8222-222222222222",
				Order:     1,
				Name:      "Example Steam",
				Issuer:    "Steam",
				Type:      secret.TypeSteam,
				Secret:    []byte("fedcba0987654321"),
				Digits:    5,
				Period:    30,
				Algorithm: "SHA1",
				CreatedAt: created,
				UpdatedAt: created,
				Extras: Extras{
					Steam: &SteamExtras{
						DeviceID:       "android:00112233-4455-6677-8899-aabbccddeeff",
						SteamData:      steamData,
						SessionData:    sessionData,
						ServerTimeDiff: 1500,
					},
				},
			},
			{
				ID:        "33333333-3333-4333-8333-333333333333",
				Order:     2,
				Name:      "Example Battle.net",
				Issuer:    "Battle.net",
				Type:      secret.TypeBattleNet,
				Secret:    []byte("abcdef0123456789"),
				Digits:    8,
				Period:    30,
				Algorithm: "SHA1",
				CreatedAt: created,
				UpdatedAt: created,
				Extras: Extras{
					BattleNet: &BattleNetExtras{
						Serial:              "US-1234-5678-9012",
						RestoreCodeVerified: true,
					},
				},
			},
		},
	}
}

func TestSealOpenPasswordRoundTrip(t *testing.T) {
	original := sampleVault()

	sealed, err := SealPassword(original, "fake-vault-password", testParams())
	if err != nil {
		t.Fatalf("SealPassword: %v", err)
	}

	opened, err := OpenPassword(sealed, "fake-vault-password")
	if err != nil {
		t.Fatalf("OpenPassword: %v", err)
	}
	if !reflect.DeepEqual(opened, original) {
		t.Errorf("round trip mismatch:\ngot  %+v\nwant %+v", opened, original)
	}
}

func TestOpenPasswordWrongPassword(t *testing.T) {
	sealed, err := SealPassword(sampleVault(), "fake-vault-password", testParams())
	if err != nil {
		t.Fatalf("SealPassword: %v", err)
	}

	if _, err := OpenPassword(sealed, "wrong-password"); err == nil {
		t.Error("wrong password unexpectedly opened the vault")
	}
}

func TestOpenPasswordRejectsTampering(t *testing.T) {
	sealed, err := SealPassword(sampleVault(), "fake-vault-password", testParams())
	if err != nil {
		t.Fatalf("SealPassword: %v", err)
	}

	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := OpenPassword(tampered, "fake-vault-password"); err == nil {
		t.Error("tampered ciphertext unexpectedly opened")
	}

	if _, err := OpenPassword(sealed[:len(sealed)-10], "fake-vault-password"); err == nil {
		t.Error("truncated vault unexpectedly opened")
	}

	badMagic := append([]byte(nil), sealed...)
	badMagic[0] = 'X'
	if _, err := OpenPassword(badMagic, "fake-vault-password"); err == nil {
		t.Error("bad magic unexpectedly opened")
	}
}

func TestKeyRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x37}, crypto.AESGCMKeyLen)
	original := sampleVault()

	sealed, err := SealKey(original, key)
	if err != nil {
		t.Fatalf("SealKey: %v", err)
	}

	opened, err := OpenKey(sealed, key)
	if err != nil {
		t.Fatalf("OpenKey: %v", err)
	}
	if !reflect.DeepEqual(opened, original) {
		t.Errorf("key round trip mismatch")
	}
}

func TestKeyMismatchAndModeMismatch(t *testing.T) {
	key := bytes.Repeat([]byte{0x37}, crypto.AESGCMKeyLen)
	sealed, err := SealKey(sampleVault(), key)
	if err != nil {
		t.Fatalf("SealKey: %v", err)
	}

	otherKey := bytes.Repeat([]byte{0x38}, crypto.AESGCMKeyLen)
	if _, err := OpenKey(sealed, otherKey); err == nil {
		t.Error("wrong raw key unexpectedly opened the vault")
	}
	if _, err := OpenPassword(sealed, "fake-vault-password"); err == nil {
		t.Error("password mode unexpectedly opened a keyring vault")
	}

	passwordSealed, err := SealPassword(sampleVault(), "fake-vault-password", testParams())
	if err != nil {
		t.Fatalf("SealPassword: %v", err)
	}
	if _, err := OpenKey(passwordSealed, key); err == nil {
		t.Error("key mode unexpectedly opened a password vault")
	}
}

func TestSaveLoadFileAndBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.bin")

	first := sampleVault()
	if err := SaveFile(path, first, "fake-vault-password", testParams()); err != nil {
		t.Fatalf("SaveFile: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("vault permissions = %o, want 600", mode)
	}

	second := sampleVault()
	second.NextOrder = 4
	second.UpdatedAt = fixedTime().Add(time.Hour)
	if err := SaveFile(path, second, "fake-vault-password", testParams()); err != nil {
		t.Fatalf("second SaveFile: %v", err)
	}

	if _, err := os.Stat(path + ".bak"); err != nil {
		t.Fatalf("backup file missing: %v", err)
	}

	loaded, err := LoadFile(path, "fake-vault-password")
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if loaded.NextOrder != 4 {
		t.Errorf("loaded NextOrder = %d, want 4", loaded.NextOrder)
	}
}

func TestLoadFileFallsBackToBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.bin")

	first := sampleVault()
	if err := SaveFile(path, first, "fake-vault-password", testParams()); err != nil {
		t.Fatalf("SaveFile: %v", err)
	}

	second := sampleVault()
	second.NextOrder = 4
	if err := SaveFile(path, second, "fake-vault-password", testParams()); err != nil {
		t.Fatalf("second SaveFile: %v", err)
	}

	if err := os.WriteFile(path, []byte("corrupt"), 0o600); err != nil {
		t.Fatalf("corrupting vault: %v", err)
	}

	loaded, err := LoadFile(path, "fake-vault-password")
	if err != nil {
		t.Fatalf("LoadFile fallback: %v", err)
	}
	if loaded.NextOrder != first.NextOrder {
		t.Errorf("fallback loaded NextOrder = %d, want %d", loaded.NextOrder, first.NextOrder)
	}
}

func TestLoadFileFailsWithoutBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.bin")
	if err := os.WriteFile(path, []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path, "fake-vault-password"); err == nil {
		t.Error("corrupt vault without backup unexpectedly loaded")
	}
}

func TestAuthenticatorLock(t *testing.T) {
	auth := &Authenticator{
		ID:        "44444444-4444-4444-8444-444444444444",
		Name:      "Locked example",
		Type:      secret.TypeTrion,
		Secret:    []byte("FAKE-TRION-SECRET-0099"),
		Digits:    6,
		Period:    30,
		Algorithm: "SHA1",
		Extras: Extras{
			Trion: &TrionExtras{Serial: "ABCD1234", DeviceID: "1234567890ABCDE"},
		},
	}

	if err := LockAuthenticator(auth, "fake-lock-password", testParams()); err != nil {
		t.Fatalf("LockAuthenticator: %v", err)
	}
	if !auth.Locked || auth.LockedPayload == nil {
		t.Fatal("authenticator was not marked locked")
	}
	if len(auth.Secret) != 0 || auth.Extras.Trion != nil {
		t.Fatal("locked authenticator still exposes secret or extras")
	}

	if err := LockAuthenticator(auth, "fake-lock-password", testParams()); err == nil {
		t.Error("locking an already locked authenticator unexpectedly succeeded")
	}

	if err := UnlockAuthenticator(auth, "wrong-password"); err == nil {
		t.Error("wrong lock password unexpectedly unlocked")
	}

	if err := UnlockAuthenticator(auth, "fake-lock-password"); err != nil {
		t.Fatalf("UnlockAuthenticator: %v", err)
	}
	if auth.Locked || auth.LockedPayload != nil {
		t.Fatal("authenticator still marked locked after unlock")
	}
	if string(auth.Secret) != "FAKE-TRION-SECRET-0099" {
		t.Errorf("secret = %q", auth.Secret)
	}
	if auth.Extras.Trion == nil || auth.Extras.Trion.Serial != "ABCD1234" {
		t.Errorf("extras not restored: %+v", auth.Extras)
	}
}

func TestMergeAuthenticators(t *testing.T) {
	v := sampleVault()
	now := fixedTime().Add(time.Hour)

	entries := []*Authenticator{
		{ID: "11111111-1111-4111-8111-111111111111", Name: "Example TOTP", Type: secret.TypeTOTP, Secret: []byte{1}, Digits: 6, Period: 30},
		{Name: "Fresh entry", Type: secret.TypeTOTP, Secret: []byte{2}, Digits: 6, Period: 30},
	}

	added, renamed, skipped := MergeAuthenticators(v, entries, now)
	if added != 2 || renamed != 1 || skipped != 0 {
		t.Fatalf("added/renamed/skipped = %d/%d/%d, want 2/1/0", added, renamed, skipped)
	}

	seenIDs := map[string]bool{}
	for _, auth := range v.Authenticators {
		if seenIDs[auth.ID] {
			t.Errorf("duplicate ID %q", auth.ID)
		}
		seenIDs[auth.ID] = true
	}
	if v.Authenticators[3].Name != "Example TOTP (2)" {
		t.Errorf("merged name = %q", v.Authenticators[3].Name)
	}
	if v.Authenticators[3].ID == "11111111-1111-4111-8111-111111111111" {
		t.Error("colliding ID was reused")
	}
	if v.NextOrder != 5 {
		t.Errorf("NextOrder = %d, want 5", v.NextOrder)
	}
}

func TestFindDuplicateAuthenticator(t *testing.T) {
	v := sampleVault()

	duplicate := &Authenticator{Type: secret.TypeTOTP, Secret: []byte("12345678901234567890")}
	if found := FindDuplicate(v.Authenticators, duplicate); found == nil || found.Name != "Example TOTP" {
		t.Errorf("duplicate not found: %+v", found)
	}

	otherType := &Authenticator{Type: secret.TypeHOTP, Secret: []byte("12345678901234567890")}
	if found := FindDuplicate(v.Authenticators, otherType); found != nil {
		t.Errorf("different type matched as duplicate: %+v", found)
	}

	locked := &Authenticator{ID: "locked", Name: "Locked", Type: secret.TypeTOTP, Locked: true}
	if found := FindDuplicate([]*Authenticator{locked}, duplicate); found != nil {
		t.Errorf("locked authenticator without a secret matched as duplicate: %+v", found)
	}
}

func TestMergeAuthenticatorsSkipsDuplicates(t *testing.T) {
	v := sampleVault()
	now := fixedTime().Add(time.Hour)

	entries := []*Authenticator{
		{Name: "Duplicate TOTP", Type: secret.TypeTOTP, Secret: []byte("12345678901234567890")},
		{Name: "Batch A", Type: secret.TypeTOTP, Secret: []byte("batch-secret")},
		{Name: "Batch A again", Type: secret.TypeTOTP, Secret: []byte("batch-secret")},
		{Name: "Fresh", Type: secret.TypeTOTP, Secret: []byte("fresh-secret"),
			Metadata: map[string]string{"color": "blue"}},
	}

	added, renamed, skipped := MergeAuthenticators(v, entries, now)
	if added != 2 || renamed != 0 || skipped != 2 {
		t.Fatalf("added/renamed/skipped = %d/%d/%d, want 2/0/2", added, renamed, skipped)
	}

	fresh := v.Authenticators[len(v.Authenticators)-1]
	if fresh.Name != "Fresh" || fresh.Metadata["color"] != "blue" {
		t.Errorf("fresh entry = %+v", fresh)
	}

	seen := map[string]secret.Type{}
	for _, auth := range v.Authenticators {
		key := string(auth.Secret)
		if previous, ok := seen[key]; ok && previous == auth.Type {
			t.Errorf("duplicate secret %q imported twice", key)
		}
		seen[key] = auth.Type
	}
}
