// Package secret implements the WinAuth SecretData text format used to
// persist authenticator secrets and type-specific extension segments.
package secret

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/wxccs/totem/internal/otp"
)

// Type identifies the authenticator type that owns a SecretData value.
type Type string

const (
	// TypeTOTP is a time-based RFC 6238 authenticator.
	TypeTOTP Type = "totp"
	// TypeHOTP is a counter-based RFC 4226 authenticator.
	TypeHOTP Type = "hotp"
	// TypeSteam is a Steam Guard authenticator.
	TypeSteam Type = "steam"
	// TypeBattleNet is a Battle.net authenticator.
	TypeBattleNet Type = "battlenet"
	// TypeTrion is a Trion/Glyph authenticator.
	TypeTrion Type = "trion"
)

// Errors returned while decoding SecretData values.
var (
	ErrInvalidType = errors.New("secret: unknown authenticator type")
	ErrInvalidData = errors.New("secret: invalid SecretData")
)

// Data is the decoded form of a SecretData string.
type Data struct {
	Type      Type
	Secret    []byte
	Digits    int
	Algorithm otp.Algorithm
	Period    int

	// Counter is the persisted HOTP counter.
	Counter uint64

	// Serial and DeviceID hold the raw decoded extension values for
	// Battle.net, Steam and Trion authenticators.
	Serial   []byte
	DeviceID []byte
	// SteamData and SessionData hold the decoded JSON documents stored in
	// the Steam extension segments.
	SteamData   []byte
	SessionData []byte
}

// valid reports whether the type is part of the supported type model.
func (t Type) valid() bool {
	switch t {
	case TypeTOTP, TypeHOTP, TypeSteam, TypeBattleNet, TypeTrion:
		return true
	default:
		return false
	}
}

// Parse decodes a SecretData string for the given authenticator type,
// including the historical WinAuth formats.
func Parse(raw string, typ Type) (*Data, error) {
	if !typ.valid() {
		return nil, fmt.Errorf("%w: %q", ErrInvalidType, typ)
	}

	parts := strings.Split(raw, "|")
	if data, handled, err := parseLegacy(parts, typ); handled {
		return data, err
	}

	fields := strings.Split(parts[0], "\t")
	if len(fields) != 4 {
		return nil, fmt.Errorf("%w: expected 4 tab-separated fields, got %d", ErrInvalidData, len(fields))
	}

	secretBytes, err := hex.DecodeString(fields[0])
	if err != nil {
		return nil, fmt.Errorf("%w: decoding secret: %w", ErrInvalidData, err)
	}

	digits, err := strconv.Atoi(fields[1])
	if err != nil || digits < 1 || digits > 9 {
		return nil, fmt.Errorf("%w: invalid digits %q", ErrInvalidData, fields[1])
	}

	algorithm, err := otp.ParseAlgorithm(fields[2])
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidData, err)
	}

	period, err := strconv.Atoi(fields[3])
	if err != nil || period <= 0 {
		return nil, fmt.Errorf("%w: invalid period %q", ErrInvalidData, fields[3])
	}

	data := &Data{
		Type:      typ,
		Secret:    secretBytes,
		Digits:    digits,
		Algorithm: algorithm,
		Period:    period,
	}
	if err := parseExtensions(data, parts[1:]); err != nil {
		return nil, err
	}
	return data, nil
}

// parseLegacy handles the bare-string historical layouts that do not use
// tab-separated primary fields. The second return value reports whether the
// input matched one of those layouts.
func parseLegacy(parts []string, typ Type) (*Data, bool, error) {
	if len(parts) != 1 || strings.Contains(parts[0], "\t") {
		return nil, false, nil
	}

	switch typ {
	case TypeTrion:
		// WinAuth 3.0.2 stored a plaintext serial (with hyphens) as the
		// entire value.
		if !strings.Contains(parts[0], "-") {
			return nil, false, nil
		}
		serial := []byte(parts[0])
		return &Data{
			Type:      typ,
			Secret:    serial,
			Serial:    serial,
			Digits:    6,
			Algorithm: otp.SHA1,
			Period:    30,
		}, true, nil

	case TypeBattleNet:
		// WinAuth 2.0 stored a bare hex string: the first 40 hex characters
		// are the secret and the remainder is the hex serial.
		raw := strings.TrimSpace(parts[0])
		if len(raw) < 40 || len(raw)%2 != 0 {
			return nil, true, fmt.Errorf("%w: invalid legacy Battle.net data", ErrInvalidData)
		}
		secret, err := hex.DecodeString(raw[:40])
		if err != nil {
			return nil, true, fmt.Errorf("%w: decoding legacy Battle.net secret: %w", ErrInvalidData, err)
		}
		var serial []byte
		if len(raw) > 40 {
			serial, err = hex.DecodeString(raw[40:])
			if err != nil {
				return nil, true, fmt.Errorf("%w: decoding legacy Battle.net serial: %w", ErrInvalidData, err)
			}
		}
		return &Data{
			Type:      typ,
			Secret:    secret,
			Serial:    serial,
			Digits:    8,
			Algorithm: otp.SHA1,
			Period:    30,
		}, true, nil
	default:
		return nil, false, nil
	}
}

// parseExtensions decodes the type-specific segments after the primary
// fields.
func parseExtensions(data *Data, extensions []string) error {
	switch data.Type {
	case TypeTOTP:
		if len(extensions) != 0 {
			return fmt.Errorf("%w: totp does not take extension segments", ErrInvalidData)
		}

	case TypeHOTP:
		if len(extensions) != 1 {
			return fmt.Errorf("%w: hotp requires exactly one counter segment", ErrInvalidData)
		}
		counter, err := strconv.ParseUint(extensions[0], 10, 64)
		if err != nil {
			return fmt.Errorf("%w: invalid hotp counter %q", ErrInvalidData, extensions[0])
		}
		data.Counter = counter

	case TypeBattleNet:
		switch len(extensions) {
		case 0:
			// No serial stored.
		case 1:
			serial, err := decodeHexField(extensions[0], "battlenet serial")
			if err != nil {
				return err
			}
			data.Serial = serial
		case 2:
			// WinAuth 3.0.6 three-segment layout: [primary, script, serial].
			serial, err := decodeHexField(extensions[1], "battlenet serial")
			if err != nil {
				return err
			}
			data.Serial = serial
		default:
			return fmt.Errorf("%w: unexpected battlenet extension count %d", ErrInvalidData, len(extensions))
		}

	case TypeSteam:
		return parseSteamExtensions(data, extensions)

	case TypeTrion:
		switch len(extensions) {
		case 0:
			// No extras stored.
		case 1:
			serial, err := decodeHexField(extensions[0], "trion serial")
			if err != nil {
				return err
			}
			data.Serial = serial
		case 2, 3:
			// The 3.0.6 four-segment layout appends an ignored segment.
			serial, err := decodeHexField(extensions[0], "trion serial")
			if err != nil {
				return err
			}
			deviceID, err := decodeHexField(extensions[1], "trion device id")
			if err != nil {
				return err
			}
			data.Serial = serial
			data.DeviceID = deviceID
		default:
			return fmt.Errorf("%w: unexpected trion extension count %d", ErrInvalidData, len(extensions))
		}
	}
	return nil
}

// parseSteamExtensions decodes the Steam serial, device ID, SteamData and
// SessionData segments, wrapping a legacy plaintext revocation code.
func parseSteamExtensions(data *Data, extensions []string) error {
	if len(extensions) > 4 {
		return fmt.Errorf("%w: unexpected steam extension count %d", ErrInvalidData, len(extensions))
	}
	if len(extensions) == 0 {
		return nil
	}

	// Legacy two-segment layout: primary|plaintext revocation code.
	if len(extensions) == 1 {
		if _, err := hex.DecodeString(extensions[0]); err != nil {
			data.SteamData = wrapRevocationCode(extensions[0])
			return nil
		}
	}

	serial, err := decodeHexField(extensions[0], "steam serial")
	if err != nil {
		return err
	}
	data.Serial = serial

	if len(extensions) >= 2 {
		deviceID, err := decodeHexField(extensions[1], "steam device id")
		if err != nil {
			return err
		}
		data.DeviceID = deviceID
	}

	if len(extensions) >= 3 {
		steamData, err := hex.DecodeString(extensions[2])
		if err != nil {
			// Legacy plaintext revocation code stored in the SteamData slot.
			data.SteamData = wrapRevocationCode(extensions[2])
		} else {
			data.SteamData = steamData
		}
	}

	if len(extensions) >= 4 {
		sessionData, err := decodeHexField(extensions[3], "steam session data")
		if err != nil {
			return err
		}
		data.SessionData = sessionData
	}
	return nil
}

// decodeHexField decodes one hex extension segment.
func decodeHexField(value, name string) ([]byte, error) {
	decoded, err := hex.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding %s: %w", ErrInvalidData, name, err)
	}
	return decoded, nil
}

// wrapRevocationCode wraps a legacy plaintext Steam revocation code in the
// SteamData JSON envelope.
func wrapRevocationCode(code string) []byte {
	wrapped, err := json.Marshal(map[string]string{"revocation_code": code})
	if err != nil {
		return []byte(code)
	}
	return wrapped
}

// Format renders data as a canonical SecretData string.
func Format(data *Data) (string, error) {
	if data == nil {
		return "", fmt.Errorf("%w: nil data", ErrInvalidData)
	}
	if !data.Type.valid() {
		return "", fmt.Errorf("%w: %q", ErrInvalidType, data.Type)
	}
	if data.Digits < 1 || data.Digits > 9 {
		return "", fmt.Errorf("%w: digits %d", otp.ErrInvalidDigits, data.Digits)
	}
	if data.Period <= 0 {
		return "", fmt.Errorf("%w: period %d", otp.ErrInvalidPeriod, data.Period)
	}
	switch data.Algorithm {
	case otp.SHA1, otp.SHA256, otp.SHA512:
	default:
		return "", fmt.Errorf("%w: %q", otp.ErrUnknownAlgorithm, data.Algorithm)
	}

	primary := fmt.Sprintf("%s\t%d\t%s\t%d",
		hex.EncodeToString(data.Secret), data.Digits, data.Algorithm.HMACName(), data.Period)

	switch data.Type {
	case TypeTOTP:
		return primary, nil
	case TypeHOTP:
		return primary + "|" + strconv.FormatUint(data.Counter, 10), nil
	case TypeBattleNet:
		if len(data.Serial) == 0 {
			return primary, nil
		}
		return primary + "|" + hex.EncodeToString(data.Serial), nil
	case TypeSteam:
		return primary + formatVariableExtensions([][]byte{
			data.Serial, data.DeviceID, data.SteamData, data.SessionData,
		}), nil
	case TypeTrion:
		return primary + formatVariableExtensions([][]byte{data.Serial, data.DeviceID}), nil
	default:
		return "", fmt.Errorf("%w: %q", ErrInvalidType, data.Type)
	}
}

// formatVariableExtensions renders extension segments up to the last
// non-empty field, preserving positions with empty segments.
func formatVariableExtensions(fields [][]byte) string {
	last := -1
	for i, field := range fields {
		if len(field) > 0 {
			last = i
		}
	}
	if last < 0 {
		return ""
	}

	var builder strings.Builder
	for i := 0; i <= last; i++ {
		builder.WriteString("|")
		builder.WriteString(hex.EncodeToString(fields[i]))
	}
	return builder.String()
}

// battleNetRestoreAlphabet is the 32-character Battle.net restore-code
// alphabet: digits plus uppercase letters excluding I, L, O and S.
const battleNetRestoreAlphabet = "0123456789ABCDEFGHJKMNPQRTUVWXYZ"

// RestoreCode derives the Battle.net restore code:
// the last 10 bytes of SHA1(uppercased hyphen-stripped serial || secret),
// each masked with 0x1f and mapped into the 32-character alphabet.
func RestoreCode(serial string, secretKey []byte) string {
	normalized := strings.ToUpper(strings.ReplaceAll(serial, "-", ""))
	hash := sha1.New()
	hash.Write([]byte(normalized))
	hash.Write(secretKey)
	digest := hash.Sum(nil)

	code := make([]byte, 0, 10)
	for _, value := range digest[len(digest)-10:] {
		code = append(code, battleNetRestoreAlphabet[value&0x1f])
	}
	return string(code)
}
