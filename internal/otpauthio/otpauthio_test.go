package otpauthio

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/wxccs/totem/internal/secret"
	"github.com/wxccs/totem/internal/vault"
)

func sampleAuths() []*vault.Authenticator {
	secretBytes := []byte("12345678901234567890")
	return []*vault.Authenticator{
		{Name: "Google Account", Issuer: "Google", Type: secret.TypeTOTP, Secret: secretBytes, Digits: 6, Period: 30, Algorithm: "SHA1",
			Metadata: map[string]string{"color": "blue", "image": "https://example.com/logo.png"}},
		{Name: "HOTP Account", Type: secret.TypeHOTP, Secret: secretBytes, Digits: 6, Period: 30, Algorithm: "SHA1", Counter: 9},
		{
			Name: "Battle.net Account", Issuer: "Battle.net", Type: secret.TypeBattleNet,
			Secret: secretBytes, Digits: 8, Period: 30, Algorithm: "SHA1",
			Extras: vault.Extras{BattleNet: &vault.BattleNetExtras{Serial: "US-1234-5678-9012"}},
		},
		{
			Name: "Steam Account", Issuer: "Steam", Type: secret.TypeSteam,
			Secret: secretBytes, Digits: 5, Period: 30, Algorithm: "SHA1",
			Extras: vault.Extras{Steam: &vault.SteamExtras{
				DeviceID:  "android:00112233-4455-6677-8899-aabbccddeeff",
				SteamData: json.RawMessage(`{"revocation_code":"FAKE-REV-001"}`),
			}},
		},
		{Name: "Trion Account", Issuer: "Trion", Type: secret.TypeTrion, Secret: []byte("FAKE-TRION")},
	}
}

func TestTextRoundTrip(t *testing.T) {
	exported, err := ExportText(sampleAuths())
	if err != nil {
		t.Fatalf("ExportText: %v", err)
	}
	if !strings.HasPrefix(exported, "# totem otpauth export\n") {
		t.Errorf("export header missing: %q", exported)
	}
	if !strings.Contains(exported, "# skipped trion entry") {
		t.Error("trion skip notice missing")
	}

	imported, err := ImportText(strings.NewReader(exported))
	if err != nil {
		t.Fatalf("ImportText: %v", err)
	}
	if len(imported) != 4 {
		t.Fatalf("imported %d entries, want 4", len(imported))
	}

	byName := map[string]*vault.Authenticator{}
	for _, auth := range imported {
		byName[auth.Name] = auth
	}

	google := byName["Google Account"]
	if google == nil || google.Type != secret.TypeTOTP || google.Issuer != "Google" {
		t.Errorf("Google entry = %+v", google)
	}
	if google.Digits != 6 || google.Period != 30 || google.Algorithm != "SHA1" {
		t.Errorf("Google parameters = %+v", google)
	}
	if google.Metadata["color"] != "blue" || google.Metadata["image"] != "https://example.com/logo.png" {
		t.Errorf("Google metadata = %+v", google.Metadata)
	}

	hotp := byName["HOTP Account"]
	if hotp == nil || hotp.Type != secret.TypeHOTP || hotp.Counter != 9 {
		t.Errorf("HOTP entry = %+v", hotp)
	}

	battlenet := byName["Battle.net Account"]
	if battlenet == nil || battlenet.Type != secret.TypeBattleNet {
		t.Fatalf("Battle.net entry = %+v", battlenet)
	}
	if battlenet.Extras.BattleNet == nil || battlenet.Extras.BattleNet.Serial != "US-1234-5678-9012" {
		t.Errorf("Battle.net extras = %+v", battlenet.Extras.BattleNet)
	}

	steam := byName["Steam Account"]
	if steam == nil || steam.Type != secret.TypeSteam {
		t.Fatalf("Steam entry = %+v", steam)
	}
	if steam.Extras.Steam == nil ||
		steam.Extras.Steam.DeviceID != "android:00112233-4455-6677-8899-aabbccddeeff" ||
		string(steam.Extras.Steam.SteamData) != `{"revocation_code":"FAKE-REV-001"}` {
		t.Errorf("Steam extras = %+v", steam.Extras.Steam)
	}
}

func TestImportKeepsUnknownFieldsAsMetadata(t *testing.T) {
	text := "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&color=blue&image=https%3A%2F%2Fexample.com%2Fa.png\n"

	imported, err := ImportText(strings.NewReader(text))
	if err != nil {
		t.Fatalf("ImportText: %v", err)
	}
	if len(imported) != 1 {
		t.Fatalf("imported %d entries, want 1", len(imported))
	}
	if imported[0].Metadata["color"] != "blue" || imported[0].Metadata["image"] != "https://example.com/a.png" {
		t.Errorf("metadata = %+v", imported[0].Metadata)
	}
}

func TestExportIncludesMetadataInURI(t *testing.T) {
	exported, err := ExportText(sampleAuths())
	if err != nil {
		t.Fatalf("ExportText: %v", err)
	}
	if !strings.Contains(exported, "color=blue") {
		t.Errorf("export lacks metadata parameter: %s", exported)
	}
	if !strings.Contains(exported, "image=https%3A%2F%2Fexample.com%2Flogo.png") {
		t.Errorf("export lacks encoded metadata parameter: %s", exported)
	}
}

func TestImportIgnoresCommentsAndBlankLines(t *testing.T) {
	text := "# comment\n\n# another\notpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP\n"

	imported, err := ImportText(strings.NewReader(text))
	if err != nil {
		t.Fatalf("ImportText: %v", err)
	}
	if len(imported) != 1 || imported[0].Name != "alice" {
		t.Errorf("imported = %+v", imported)
	}
}

func TestImportReportsLineNumbers(t *testing.T) {
	text := "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP\nnot a uri\n"

	_, err := ImportText(strings.NewReader(text))
	if err == nil {
		t.Fatal("invalid line unexpectedly imported")
	}
	if !strings.Contains(err.Error(), "line 2") {
		t.Errorf("error lacks line number: %v", err)
	}
}

func TestExportRejectsLockedEntries(t *testing.T) {
	locked := &vault.Authenticator{Name: "Locked", Type: secret.TypeTOTP}
	if _, err := ExportText([]*vault.Authenticator{locked}); err == nil {
		t.Error("locked entry unexpectedly exported")
	}
}

func TestZipRoundTrip(t *testing.T) {
	exported, err := ExportText(sampleAuths())
	if err != nil {
		t.Fatalf("ExportText: %v", err)
	}

	var buffer bytes.Buffer
	if err := ExportZip(&buffer, exported, "fake-zip-password"); err != nil {
		t.Fatalf("ExportZip: %v", err)
	}

	importedText, err := ImportZip(bytes.NewReader(buffer.Bytes()), int64(buffer.Len()), "fake-zip-password")
	if err != nil {
		t.Fatalf("ImportZip: %v", err)
	}
	if importedText != exported {
		t.Errorf("zip round trip text differs")
	}

	if _, err := ImportZip(bytes.NewReader(buffer.Bytes()), int64(buffer.Len()), "wrong-password"); err == nil {
		t.Error("wrong zip password unexpectedly opened the archive")
	}
}

func TestFromURIImportsSteamLink(t *testing.T) {
	steamData := `{"account_name":"dw_cs147","identity_secret":"AAECAwQFBgcICQoLDA0ODxAREhM="}`
	uri := "otpauth://totp/Steam:dw_cs147?secret=JBSWY3DPEHPK3PXP&digits=5&issuer=Steam" +
		"&deviceid=android%3A00112233-4455-6677-8899-aabbccddeeff&data=" +
		url.QueryEscape(steamData)

	auth, err := FromURI(uri)
	if err != nil {
		t.Fatalf("FromURI: %v", err)
	}
	if auth.Type != secret.TypeSteam || auth.Digits != 5 {
		t.Errorf("type/digits = %q/%d", auth.Type, auth.Digits)
	}
	if auth.Extras.Steam == nil ||
		auth.Extras.Steam.DeviceID != "android:00112233-4455-6677-8899-aabbccddeeff" {
		t.Errorf("steam extras = %+v", auth.Extras.Steam)
	}
	if !strings.Contains(string(auth.Extras.Steam.SteamData), "identity_secret") {
		t.Errorf("identity secret missing from steam data")
	}

	if _, err := FromURI("not a link"); err == nil {
		t.Error("invalid link unexpectedly parsed")
	}
	if _, err := FromURI("otpauth://totp/x"); err == nil {
		t.Error("link without a secret unexpectedly parsed")
	}
}
