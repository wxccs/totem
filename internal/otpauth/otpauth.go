// Package otpauth parses and generates otpauth:// URIs.
package otpauth

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/wxccs/totem/internal/otp"
	"github.com/wxccs/totem/internal/secret"
)

// ErrInvalidURI is returned for malformed or unsupported otpauth URIs.
var ErrInvalidURI = errors.New("otpauth: invalid otpauth URI")

// knownQueryParams lists the query parameters that Params decodes. Any
// other parameter is preserved as metadata so it survives a round trip.
var knownQueryParams = map[string]bool{
	"secret": true, "issuer": true, "digits": true, "period": true,
	"algorithm": true, "counter": true, "icon": true, "serial": true,
	"deviceid": true, "data": true,
}

// Params holds the decoded fields of an otpauth:// URI.
type Params struct {
	Type      secret.Type
	Label     string
	Issuer    string
	Secret    []byte
	Digits    int
	Period    int
	Algorithm otp.Algorithm
	Counter   uint64
	Icon      string

	// Serial, DeviceID and SteamData carry the type-specific extras used
	// by Battle.net and Steam export lines.
	Serial    string
	DeviceID  string
	SteamData string

	// Metadata carries query parameters that the otpauth format does not
	// define, so third-party fields survive import and export.
	Metadata map[string]string
}

// Parse decodes an otpauth:// URI.
func Parse(raw string) (*Params, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidURI, err)
	}
	if parsed.Scheme != "otpauth" {
		return nil, fmt.Errorf("%w: scheme %q", ErrInvalidURI, parsed.Scheme)
	}

	var typ secret.Type
	switch strings.ToLower(parsed.Host) {
	case "totp":
		typ = secret.TypeTOTP
	case "hotp":
		typ = secret.TypeHOTP
	default:
		return nil, fmt.Errorf("%w: unsupported type %q", ErrInvalidURI, parsed.Host)
	}

	label := strings.TrimPrefix(parsed.Path, "/")
	query := parsed.Query()

	secretParam := query.Get("secret")
	if secretParam == "" {
		return nil, fmt.Errorf("%w: missing secret", ErrInvalidURI)
	}
	secretBytes, err := otp.DecodeBase32(secretParam)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding secret: %w", ErrInvalidURI, err)
	}
	if len(secretBytes) == 0 {
		return nil, fmt.Errorf("%w: empty secret", ErrInvalidURI)
	}

	digits := 6
	if value := query.Get("digits"); value != "" {
		digits, err = strconv.Atoi(value)
		if err != nil || digits < 1 || digits > 9 {
			return nil, fmt.Errorf("%w: invalid digits %q", ErrInvalidURI, value)
		}
	}

	period := 30
	if value := query.Get("period"); value != "" {
		period, err = strconv.Atoi(value)
		if err != nil || period <= 0 {
			return nil, fmt.Errorf("%w: invalid period %q", ErrInvalidURI, value)
		}
	}

	algorithm := otp.SHA1
	if value := query.Get("algorithm"); value != "" {
		algorithm, err = otp.ParseAlgorithm(value)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidURI, err)
		}
	}

	var counter uint64
	if typ == secret.TypeHOTP {
		if value := query.Get("counter"); value != "" {
			counter, err = strconv.ParseUint(value, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid counter %q", ErrInvalidURI, value)
			}
		}
	}

	issuer := strings.TrimSpace(query.Get("issuer"))
	if first, rest, found := strings.Cut(label, ":"); found {
		label = strings.TrimSpace(rest)
		if issuer == "" {
			issuer = strings.TrimSpace(first)
		}
	}

	return &Params{
		Type:      typ,
		Label:     strings.TrimSpace(label),
		Issuer:    issuer,
		Secret:    secretBytes,
		Digits:    digits,
		Period:    period,
		Algorithm: algorithm,
		Counter:   counter,
		Icon:      query.Get("icon"),
		Serial:    query.Get("serial"),
		DeviceID:  query.Get("deviceid"),
		SteamData: query.Get("data"),
		Metadata:  collectMetadata(query),
	}, nil
}

// collectMetadata returns the query parameters not defined by the otpauth
// format. Repeated keys keep their first value.
func collectMetadata(query url.Values) map[string]string {
	var metadata map[string]string
	for key, values := range query {
		if key == "" || knownQueryParams[key] {
			continue
		}
		if metadata == nil {
			metadata = make(map[string]string)
		}
		if len(values) > 0 {
			metadata[key] = values[0]
			continue
		}
		metadata[key] = ""
	}
	return metadata
}

// Generate renders Params as an otpauth:// URI.
func Generate(params *Params) (string, error) {
	if params == nil {
		return "", fmt.Errorf("%w: nil parameters", ErrInvalidURI)
	}
	if params.Type != secret.TypeTOTP && params.Type != secret.TypeHOTP {
		return "", fmt.Errorf("%w: unsupported type %q", ErrInvalidURI, params.Type)
	}
	if len(params.Secret) == 0 {
		return "", fmt.Errorf("%w: empty secret", ErrInvalidURI)
	}

	label := params.Label
	if params.Issuer != "" {
		label = params.Issuer + ":" + params.Label
	}

	query := url.Values{}
	query.Set("secret", otp.EncodeBase32(params.Secret))
	if params.Issuer != "" {
		query.Set("issuer", params.Issuer)
	}

	digits := params.Digits
	if digits == 0 {
		digits = 6
	}
	query.Set("digits", strconv.Itoa(digits))

	period := params.Period
	if period == 0 {
		period = 30
	}
	query.Set("period", strconv.Itoa(period))

	algorithm := params.Algorithm
	if algorithm == "" {
		algorithm = otp.SHA1
	}
	query.Set("algorithm", string(algorithm))

	if params.Type == secret.TypeHOTP {
		query.Set("counter", strconv.FormatUint(params.Counter, 10))
	}
	if params.Icon != "" {
		query.Set("icon", params.Icon)
	}
	if params.Serial != "" {
		query.Set("serial", params.Serial)
	}
	if params.DeviceID != "" {
		query.Set("deviceid", params.DeviceID)
	}
	if params.SteamData != "" {
		query.Set("data", params.SteamData)
	}
	for key, value := range params.Metadata {
		if key == "" || knownQueryParams[key] {
			continue
		}
		query.Set(key, value)
	}

	uri := url.URL{
		Scheme:   "otpauth",
		Host:     string(params.Type),
		Path:     "/" + label,
		RawQuery: query.Encode(),
	}
	return uri.String(), nil
}
