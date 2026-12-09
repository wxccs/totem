package winauthimport

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/wxccs/totem/internal/secret"
	"github.com/wxccs/totem/internal/vault"
)

const (
	configPassword  = "totem-fixture-password-do-not-use"
	perAuthPassword = "totem-auth-fixture-password-do-not-use"

	googleID     = "00000000-0000-4000-8000-000000000001"
	hotpID       = "00000000-0000-4000-8000-000000000005"
	steamID      = "00000000-0000-4000-8000-000000000006"
	battlenetID  = "00000000-0000-4000-8000-000000000007"
	trionID      = "00000000-0000-4000-8000-000000000008"
	fixtureNowMs = int64(1_767_225_600_000)

	steamDevice     = "android:00112233-4455-6677-8899-aabbccddeeff"
	steamDataJSON   = `{"revocation_code":"FAKE-REV-001","serial_number":"FAKE-SERIAL-0001"}`
	sessionDataJSON = `{"steamid":"76561190000000000"}`
	battlenetSerial = "US-1234-5678-9012"
	trionSecretText = "FAKE-TRION-SECRET-0099"
	trionSerial     = "ABCD1234"
	trionDeviceID   = "1234567890ABCDE"
)

func importFixture(t *testing.T, name string, opts Options) *Result {
	t.Helper()
	result, err := ImportFile(joinTestdata(name), opts)
	if err != nil {
		t.Fatalf("ImportFile(%s): %v", name, err)
	}
	return result
}

func joinTestdata(name string) string {
	return "../../testdata/" + name
}

func findByID(result *Result, id string) *ImportedAuthenticator {
	for _, auth := range result.Authenticators {
		if auth.ID == id {
			return auth
		}
	}
	return nil
}

func TestImportPasswordProtectedFixture(t *testing.T) {
	result := importFixture(t, "winauth_password.xml", Options{
		Password: configPassword,
		PerAuthenticatorPasswords: map[string]string{
			hotpID: perAuthPassword,
		},
	})

	if len(result.Authenticators) != 8 {
		t.Fatalf("imported %d authenticators, want 8", len(result.Authenticators))
	}
	if len(result.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", result.Warnings)
	}

	google := findByID(result, googleID)
	if google == nil {
		t.Fatal("Google authenticator missing")
	}
	if google.Type != secret.TypeTOTP || google.Issuer != "Google" || google.Name != "Google Account" {
		t.Errorf("unexpected Google entry: %+v", google)
	}
	if string(google.Secret) != "12345678901234567890" {
		t.Errorf("Google secret = %q", google.Secret)
	}
	if google.Digits != 6 || google.Period != 30 || google.Algorithm != "SHA1" {
		t.Errorf("Google parameters: %+v", google)
	}
	if !google.AutoRefresh {
		t.Error("Google AutoRefresh not imported")
	}
	if google.Icon.Kind != "preset" || google.Icon.Value != "google" {
		t.Errorf("Google icon = %+v", google.Icon)
	}
	if google.Hotkey == nil || google.Hotkey.Key != "0x4B" || google.Hotkey.Action != "copy" {
		t.Errorf("Google hotkey = %+v", google.Hotkey)
	}
	if !google.CreatedAt.Equal(time.UnixMilli(fixtureNowMs)) {
		t.Errorf("Google CreatedAt = %v", google.CreatedAt)
	}

	microsoft := findByID(result, "00000000-0000-4000-8000-000000000002")
	if microsoft == nil || microsoft.Issuer != "Microsoft" {
		t.Errorf("Microsoft entry = %+v", microsoft)
	}
	guildwars := findByID(result, "00000000-0000-4000-8000-000000000003")
	if guildwars == nil || guildwars.Issuer != "Guild Wars 2" {
		t.Errorf("Guild Wars entry = %+v", guildwars)
	}
	okta := findByID(result, "00000000-0000-4000-8000-000000000004")
	if okta == nil || okta.Issuer != "Okta Verify" {
		t.Errorf("Okta entry = %+v", okta)
	}

	hotp := findByID(result, hotpID)
	if hotp == nil {
		t.Fatal("HOTP authenticator missing")
	}
	if hotp.Type != secret.TypeHOTP || hotp.Counter != 7 {
		t.Errorf("HOTP entry = %+v", hotp)
	}

	steam := findByID(result, steamID)
	if steam == nil || steam.Type != secret.TypeSteam {
		t.Fatalf("Steam entry = %+v", steam)
	}
	if steam.Digits != 5 {
		t.Errorf("Steam digits = %d", steam.Digits)
	}
	if steam.Extras.Steam == nil {
		t.Fatal("Steam extras missing")
	}
	if steam.Extras.Steam.DeviceID != steamDevice {
		t.Errorf("Steam device = %q", steam.Extras.Steam.DeviceID)
	}
	if string(steam.Extras.Steam.SteamData) != steamDataJSON {
		t.Errorf("SteamData = %s", steam.Extras.Steam.SteamData)
	}
	if string(steam.Extras.Steam.SessionData) != sessionDataJSON {
		t.Errorf("SessionData = %s", steam.Extras.Steam.SessionData)
	}
	if steam.Extras.Steam.ServerTimeDiff != 1500 {
		t.Errorf("ServerTimeDiff = %d", steam.Extras.Steam.ServerTimeDiff)
	}

	battlenet := findByID(result, battlenetID)
	if battlenet == nil || battlenet.Type != secret.TypeBattleNet {
		t.Fatalf("Battle.net entry = %+v", battlenet)
	}
	if battlenet.Extras.BattleNet == nil {
		t.Fatal("Battle.net extras missing")
	}
	if battlenet.Extras.BattleNet.Serial != battlenetSerial {
		t.Errorf("serial = %q", battlenet.Extras.BattleNet.Serial)
	}
	if !battlenet.Extras.BattleNet.RestoreCodeVerified {
		t.Error("RestoreCodeVerified not imported")
	}

	trion := findByID(result, trionID)
	if trion == nil || trion.Type != secret.TypeTrion {
		t.Fatalf("Trion entry = %+v", trion)
	}
	if string(trion.Secret) != trionSecretText {
		t.Errorf("Trion secret = %q", trion.Secret)
	}
	if trion.Extras.Trion == nil ||
		trion.Extras.Trion.Serial != trionSerial ||
		trion.Extras.Trion.DeviceID != trionDeviceID {
		t.Errorf("Trion extras = %+v", trion.Extras.Trion)
	}
}

func TestImportWrongPassword(t *testing.T) {
	_, err := ImportFile(joinTestdata("winauth_password.xml"), Options{Password: "wrong-password"})
	if !errors.Is(err, ErrWrongPassword) {
		t.Errorf("error = %v, want ErrWrongPassword", err)
	}
}

func TestImportSkipsPerAuthenticatorWithoutPassword(t *testing.T) {
	result := importFixture(t, "winauth_password.xml", Options{Password: configPassword})

	if len(result.Authenticators) != 7 {
		t.Errorf("imported %d authenticators, want 7", len(result.Authenticators))
	}
	if findByID(result, hotpID) != nil {
		t.Error("per-authenticator encrypted entry was imported without its password")
	}
	if len(result.Warnings) == 0 {
		t.Error("expected a warning for the skipped per-authenticator entry")
	}
	found := false
	for _, warning := range result.Warnings {
		if strings.Contains(warning, "HOTP Account") {
			found = true
		}
	}
	if !found {
		t.Errorf("warning does not mention the skipped entry: %v", result.Warnings)
	}
}

func TestImportPlaintextFixture(t *testing.T) {
	result := importFixture(t, "winauth_plain.xml", Options{})
	if len(result.Authenticators) != 8 {
		t.Errorf("imported %d authenticators, want 8", len(result.Authenticators))
	}
	if findByID(result, googleID) == nil {
		t.Error("Google authenticator missing from plaintext import")
	}
}

func TestImportLegacyV2Fixture(t *testing.T) {
	result := importFixture(t, "winauth_v2.xml", Options{Password: configPassword})
	if len(result.Authenticators) != 8 {
		t.Errorf("imported %d authenticators, want 8", len(result.Authenticators))
	}
	if steam := findByID(result, steamID); steam == nil || steam.Type != secret.TypeSteam {
		t.Errorf("Steam entry = %+v", steam)
	}
}

func TestImportWholeRootV3Fixture(t *testing.T) {
	result := importFixture(t, "winauth_v3root.xml", Options{Password: configPassword})
	if len(result.Authenticators) != 8 {
		t.Errorf("imported %d authenticators, want 8", len(result.Authenticators))
	}
	if battlenet := findByID(result, battlenetID); battlenet == nil || battlenet.Extras.BattleNet == nil {
		t.Errorf("Battle.net entry = %+v", battlenet)
	}
}

func TestImportRejectsUnsupportedProtection(t *testing.T) {
	flags := []string{"u", "m", "a", "b", "ym"}
	for _, flag := range flags {
		t.Run(flag, func(t *testing.T) {
			doc := `<WinAuth version="3.6"><data encrypted="` + flag + `" sha1="00">00</data></WinAuth>`
			_, err := ImportXML([]byte(doc), Options{Password: configPassword})
			if !errors.Is(err, ErrUnsupportedProtection) {
				t.Fatalf("error = %v, want ErrUnsupportedProtection", err)
			}
		})
	}

	_, err := ImportXML(
		[]byte(`<WinAuth version="3.6"><data encrypted="u" sha1="00">00</data></WinAuth>`),
		Options{Password: configPassword},
	)
	if err == nil || !strings.Contains(err.Error(), "Change Protection") {
		t.Errorf("DPAPI error lacks guidance: %v", err)
	}
}

func TestImportSkipsUnknownAuthenticatorType(t *testing.T) {
	doc := `<WinAuth version="3.6">
  <WinAuthAuthenticator id="alien" type="WinAuth.AlienAuthenticator">
    <name>Alien Account</name>
    <authenticatordata><secretdata>3132\t6\tHMAC-SHA1\t30</secretdata></authenticatordata>
  </WinAuthAuthenticator>
</WinAuth>`
	result, err := ImportXML([]byte(doc), Options{})
	if err != nil {
		t.Fatalf("ImportXML: %v", err)
	}
	if len(result.Authenticators) != 0 {
		t.Errorf("imported %d authenticators, want 0", len(result.Authenticators))
	}
	if len(result.Warnings) == 0 || !strings.Contains(result.Warnings[0], "Alien Account") {
		t.Errorf("missing unknown-type warning: %v", result.Warnings)
	}
}

func TestImportRejectsInvalidXML(t *testing.T) {
	if _, err := ImportXML([]byte("not xml"), Options{}); err == nil {
		t.Error("invalid XML unexpectedly imported")
	}
}

func TestMergeIntoVault(t *testing.T) {
	result := importFixture(t, "winauth_plain.xml", Options{})

	existing := &vault.Vault{Version: 1, NextOrder: 2}
	existing.Authenticators = []*vault.Authenticator{
		{ID: "existing-1", Order: 1, Name: "Google Account", Type: secret.TypeTOTP},
		{ID: googleID, Order: 0, Name: "Some other entry", Type: secret.TypeTOTP},
	}

	merged, added, renamed := MergeIntoVault(existing, result.Authenticators, time.UnixMilli(fixtureNowMs))

	if added != 8 {
		t.Errorf("added = %d, want 8", added)
	}
	if renamed != 1 {
		t.Errorf("renamed = %d, want 1", renamed)
	}
	if merged.NextOrder != 10 {
		t.Errorf("NextOrder = %d, want 10", merged.NextOrder)
	}

	var google, duplicate *vault.Authenticator
	for _, auth := range merged.Authenticators {
		if auth.Name == "Google Account (2)" {
			google = auth
		}
		if auth.Name == "Some other entry" {
			duplicate = auth
		}
	}
	if google == nil {
		t.Fatal("conflicting name was not suffixed with (2)")
	}
	if google.ID == googleID {
		t.Error("imported GUID colliding with an existing ID was reused")
	}
	if duplicate == nil || duplicate.ID != googleID {
		t.Error("existing authenticator was modified during merge")
	}
}

func TestImportHexHashLayout(t *testing.T) {
	result := importFixture(t, "winauth_hexhash.xml", Options{
		Password:                  configPassword,
		PerAuthenticatorPasswords: map[string]string{hotpID: perAuthPassword},
	})
	if len(result.Authenticators) != 8 {
		t.Errorf("imported %d authenticators, want 8", len(result.Authenticators))
	}
	if google := findByID(result, googleID); google == nil || string(google.Secret) != "12345678901234567890" {
		t.Errorf("Google entry = %+v", google)
	}
}

func TestImportSeqSaltLayerLayout(t *testing.T) {
	result := importFixture(t, "winauth_seqsalt.xml", Options{
		Password:                  configPassword,
		PerAuthenticatorPasswords: map[string]string{hotpID: perAuthPassword},
	})
	if len(result.Authenticators) != 8 {
		t.Errorf("imported %d authenticators, want 8", len(result.Authenticators))
	}
	if trion := findByID(result, trionID); trion == nil || string(trion.Secret) != trionSecretText {
		t.Errorf("Trion entry = %+v", trion)
	}
}
