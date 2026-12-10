// Package otpauthio imports and exports authenticators as otpauth URIs,
// optionally inside a password-encrypted AES-256 zip archive.
package otpauthio

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	yekazip "github.com/yeka/zip"

	"github.com/wxccs/totem/internal/otp"
	"github.com/wxccs/totem/internal/otpauth"
	"github.com/wxccs/totem/internal/secret"
	"github.com/wxccs/totem/internal/vault"
)

// ExportFileName is the text file stored inside an encrypted export zip.
const ExportFileName = "totem-authenticators.txt"

// ErrLockedEntry reports a locked authenticator, which must be unlocked
// before it can be exported in plaintext.
var ErrLockedEntry = errors.New("otpauthio: locked authenticator cannot be exported")

// ExportText renders authenticators as one otpauth URI per line with a
// leading comment. Trion entries are skipped with a comment because their
// literal ASCII keys do not fit the otpauth format.
func ExportText(auths []*vault.Authenticator) (string, error) {
	var builder strings.Builder
	builder.WriteString("# totem otpauth export\n")

	for _, auth := range auths {
		if auth == nil {
			continue
		}
		if len(auth.Secret) == 0 {
			return "", fmt.Errorf("%w: %q", ErrLockedEntry, auth.Name)
		}
		if auth.Type == secret.TypeTrion {
			fmt.Fprintf(&builder, "# skipped trion entry %q: not representable as an otpauth URI\n", auth.Name)
			continue
		}

		algorithm := otp.SHA1
		if auth.Algorithm != "" {
			if parsed, err := otp.ParseAlgorithm(auth.Algorithm); err == nil {
				algorithm = parsed
			}
		}

		params := &otpauth.Params{
			Type:      auth.Type,
			Label:     auth.Name,
			Issuer:    auth.Issuer,
			Secret:    auth.Secret,
			Digits:    auth.Digits,
			Period:    auth.Period,
			Algorithm: algorithm,
			Counter:   auth.Counter,
			Metadata:  auth.Metadata,
		}
		if auth.Icon.Kind == "preset" && auth.Icon.Value != "" && auth.Icon.Value != "default" {
			params.Icon = auth.Icon.Value
		}

		switch auth.Type {
		case secret.TypeBattleNet:
			params.Type = secret.TypeTOTP
			if auth.Extras.BattleNet != nil {
				params.Serial = auth.Extras.BattleNet.Serial
			}
		case secret.TypeSteam:
			params.Type = secret.TypeTOTP
			if auth.Extras.Steam != nil {
				params.DeviceID = auth.Extras.Steam.DeviceID
				if len(auth.Extras.Steam.SteamData) > 0 {
					params.SteamData = string(auth.Extras.Steam.SteamData)
				}
			}
		}

		uri, err := otpauth.Generate(params)
		if err != nil {
			return "", fmt.Errorf("otpauthio: encoding %q: %w", auth.Name, err)
		}
		builder.WriteString(uri)
		builder.WriteByte('\n')
	}
	return builder.String(), nil
}

// FromURI parses one otpauth URI into an authenticator, for the "add from
// otpauth link" flow.
func FromURI(raw string) (*vault.Authenticator, error) {
	params, err := otpauth.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	return AuthenticatorFromParams(params), nil
}

// AuthenticatorFromParams builds an authenticator from parsed otpauth
// parameters, recognizing the Steam and Battle.net extras.
func AuthenticatorFromParams(params *otpauth.Params) *vault.Authenticator {
	auth := &vault.Authenticator{
		Name:      params.Label,
		Issuer:    params.Issuer,
		Secret:    params.Secret,
		Digits:    params.Digits,
		Period:    params.Period,
		Algorithm: string(params.Algorithm),
		Counter:   params.Counter,
		Icon:      vault.Icon{Kind: "preset", Value: "default"},
		Metadata:  params.Metadata,
	}
	if params.Icon != "" {
		auth.Icon.Value = params.Icon
	}

	switch {
	case params.DeviceID != "" || params.SteamData != "":
		auth.Type = secret.TypeSteam
		auth.Digits = 5
		extras := &vault.SteamExtras{DeviceID: params.DeviceID}
		if params.SteamData != "" {
			extras.SteamData = json.RawMessage(params.SteamData)
		}
		auth.Extras.Steam = extras
	case params.Serial != "":
		auth.Type = secret.TypeBattleNet
		auth.Digits = 8
		auth.Extras.BattleNet = &vault.BattleNetExtras{Serial: params.Serial}
	default:
		auth.Type = params.Type
	}

	if auth.Digits == 0 {
		auth.Digits = 6
	}
	if auth.Period == 0 {
		auth.Period = 30
	}
	return auth
}

// ImportText parses otpauth URIs from a text export. Invalid lines fail the
// import with their line number.
func ImportText(reader io.Reader) ([]*vault.Authenticator, error) {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)

	var imported []*vault.Authenticator
	line := 0
	for scanner.Scan() {
		line++
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}

		params, err := otpauth.Parse(text)
		if err != nil {
			return nil, fmt.Errorf("otpauthio: line %d: %w", line, err)
		}
		imported = append(imported, AuthenticatorFromParams(params))
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("otpauthio: reading import: %w", err)
	}
	return imported, nil
}

// ExportZip writes the text export into an AES-256 encrypted zip archive.
func ExportZip(writer io.Writer, text, password string) error {
	archive := yekazip.NewWriter(writer)
	entry, err := archive.Encrypt(ExportFileName, password, yekazip.AES256Encryption)
	if err != nil {
		return fmt.Errorf("otpauthio: creating encrypted entry: %w", err)
	}
	if _, err := io.WriteString(entry, text); err != nil {
		return fmt.Errorf("otpauthio: writing entry: %w", err)
	}
	if err := archive.Close(); err != nil {
		return fmt.Errorf("otpauthio: closing zip: %w", err)
	}
	return nil
}

// ImportZip reads the text export from an encrypted zip archive.
func ImportZip(reader io.ReaderAt, size int64, password string) (string, error) {
	archive, err := yekazip.NewReader(reader, size)
	if err != nil {
		return "", fmt.Errorf("otpauthio: opening zip: %w", err)
	}

	if len(archive.File) == 0 {
		return "", errors.New("otpauthio: zip archive is empty")
	}

	file := archive.File[0]
	file.SetPassword(password)
	entry, err := file.Open()
	if err != nil {
		return "", fmt.Errorf("otpauthio: opening %s (wrong password?): %w", file.Name, err)
	}
	data, err := io.ReadAll(entry)
	_ = entry.Close()
	if err != nil {
		return "", fmt.Errorf("otpauthio: reading %s (wrong password?): %w", file.Name, err)
	}
	return string(data), nil
}
