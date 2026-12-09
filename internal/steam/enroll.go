package steam

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Enrollment errors.
var (
	// ErrPhoneRequired reports an account without a phone number, which
	// Steam requires before adding a mobile authenticator.
	ErrPhoneRequired = errors.New("steam: a phone number must be linked to the account")
	// ErrActivationCodeRejected reports Steam's hard rejection of the SMS
	// activation code (status 89).
	ErrActivationCodeRejected = errors.New("steam: activation code rejected")
	// ErrEnrollmentIncomplete reports a finalize attempt that never
	// completed within the retry budget.
	ErrEnrollmentIncomplete = errors.New("steam: authenticator enrollment did not complete")
)

const (
	// finalizeMaxAttempts is the default retry budget for the finalize
	// step; each retry advances the authenticator time by one period.
	finalizeMaxAttempts = 30
	// finalizeRetryStepMs advances the authenticator time per retry.
	finalizeRetryStepMs = 30_000
	// enrollmentStatusActivationBad is Steam's status for a wrong SMS code.
	enrollmentStatusActivationBad = 89
)

// EnrollmentResult carries the shared secrets returned by
// AddAuthenticator. It holds OTP seeds: never log or persist it outside the
// vault.
type EnrollmentResult struct {
	SteamID        string
	SharedSecret   string
	IdentitySecret string
	SerialNumber   string
	RevocationCode string
	TokenGID       string
	URI            string
	ServerTime     int64
	Secret1        string
	Status         int
}

// AddAuthenticator registers a new Steam mobile authenticator with the given
// device identifier ("android:<uuid>"). The account must be signed in and
// have a phone number linked for the SMS activation step.
func (c *Client) AddAuthenticator(ctx context.Context, deviceIdentifier string) (*EnrollmentResult, error) {
	c.mu.Lock()
	account := c.account
	c.mu.Unlock()
	if account.AccessToken == "" || account.SteamID == "" {
		return nil, ErrNotLoggedIn
	}

	form := url.Values{}
	form.Set("access_token", account.AccessToken)
	form.Set("steamid", account.SteamID)
	form.Set("authenticator_type", "1")
	form.Set("device_identifier", deviceIdentifier)

	var payload struct {
		Response struct {
			SharedSecret   string `json:"shared_secret"`
			IdentitySecret string `json:"identity_secret"`
			SerialNumber   string `json:"serial_number"`
			RevocationCode string `json:"revocation_code"`
			TokenGID       string `json:"token_gid"`
			URI            string `json:"uri"`
			ServerTime     string `json:"server_time"`
			Secret1        string `json:"secret_1"`
			Status         int    `json:"status"`
		} `json:"response"`
	}
	if err := c.postJSON(ctx, c.apiURL+"/ITwoFactorService/AddAuthenticator/v0001", form, &payload); err != nil {
		return nil, err
	}

	response := payload.Response
	if response.SharedSecret == "" || response.IdentitySecret == "" {
		return nil, fmt.Errorf("%w: missing secrets in the response", ErrEnrollmentIncomplete)
	}
	serverTime, _ := strconv.ParseInt(response.ServerTime, 10, 64)

	result := &EnrollmentResult{
		SteamID:        account.SteamID,
		SharedSecret:   response.SharedSecret,
		IdentitySecret: response.IdentitySecret,
		SerialNumber:   response.SerialNumber,
		RevocationCode: response.RevocationCode,
		TokenGID:       response.TokenGID,
		URI:            response.URI,
		ServerTime:     serverTime,
		Secret1:        response.Secret1,
		Status:         response.Status,
	}

	// The shared secret doubles as the HMAC key of the Steam Guard codes
	// during finalization; accept it in base64 form.
	c.mu.Lock()
	c.account.SteamID = result.SteamID
	c.account.IdentitySecret = result.IdentitySecret
	c.mu.Unlock()

	return result, nil
}

// FinalizeEnrollment completes the enrollment with the SMS activation code.
// codeFn returns a full Steam Guard code for a counter; the caller computes
// it from the freshly returned shared secret. retries bounds the
// time-drift retries; zero uses 30.
func (c *Client) FinalizeEnrollment(ctx context.Context, activationCode string, codeFor func(unixMs int64) (string, error), retries int) error {
	c.mu.Lock()
	account := c.account
	now := c.now
	c.mu.Unlock()
	if account.AccessToken == "" || account.SteamID == "" {
		return ErrNotLoggedIn
	}
	if retries <= 0 {
		retries = finalizeMaxAttempts
	}

	authenticatorTime := now().UnixMilli()
	for attempt := 0; attempt < retries; attempt++ {
		code, err := codeFor(authenticatorTime)
		if err != nil {
			return fmt.Errorf("steam: generating authenticator code: %w", err)
		}

		form := url.Values{}
		form.Set("access_token", account.AccessToken)
		form.Set("steamid", account.SteamID)
		form.Set("activation_code", activationCode)
		form.Set("authenticator_code", code)
		form.Set("authenticator_time", strconv.FormatInt(authenticatorTime, 10))

		var payload struct {
			Response struct {
				Success  bool `json:"success"`
				WantMore bool `json:"want_more"`
				Status   int  `json:"status"`
			} `json:"response"`
		}
		if err := c.postJSON(ctx, c.apiURL+"/ITwoFactorService/FinalizeAddAuthenticator/v0001", form, &payload); err != nil {
			return err
		}

		switch {
		case payload.Response.Status == enrollmentStatusActivationBad:
			return ErrActivationCodeRejected
		case payload.Response.Success && !payload.Response.WantMore:
			return nil
		}
		authenticatorTime += finalizeRetryStepMs
	}
	return ErrEnrollmentIncomplete
}

// SendEnrollmentEmail asks Steam to send the "authenticator added"
// confirmation email (email_type 2).
func (c *Client) SendEnrollmentEmail(ctx context.Context) error {
	c.mu.Lock()
	account := c.account
	c.mu.Unlock()
	if account.AccessToken == "" || account.SteamID == "" {
		return ErrNotLoggedIn
	}

	form := url.Values{}
	form.Set("access_token", account.AccessToken)
	form.Set("steamid", account.SteamID)
	form.Set("email_type", "2")

	var payload struct {
		Response struct {
			Result int `json:"eresult"`
		} `json:"response"`
	}
	return c.postJSON(ctx, c.apiURL+"/ITwoFactorService/SendEmail/v0001", form, &payload)
}

// Logon opens a community web session and returns its session ID, which the
// phone-check endpoint expects.
func (c *Client) Logon(ctx context.Context) (string, error) {
	c.mu.Lock()
	account := c.account
	c.mu.Unlock()
	if account.AccessToken == "" || account.SteamID == "" {
		return "", ErrNotLoggedIn
	}

	form := url.Values{}
	form.Set("access_token", account.AccessToken)
	form.Set("steamid", account.SteamID)

	var payload struct {
		SessionID string `json:"sessionid"`
		EResult   int    `json:"eresult"`
	}
	if err := c.postJSON(ctx, c.apiURL+"/ISteamWebUserPresenceOAuth/Logon/v0001", form, &payload); err != nil {
		return "", err
	}
	if payload.SessionID == "" {
		return "", fmt.Errorf("steam: logon returned no session (eresult %d)", payload.EResult)
	}
	return payload.SessionID, nil
}

// Logoff closes the community web session.
func (c *Client) Logoff(ctx context.Context) error {
	c.mu.Lock()
	account := c.account
	c.mu.Unlock()
	if account.AccessToken == "" {
		return ErrNotLoggedIn
	}

	form := url.Values{}
	form.Set("access_token", account.AccessToken)
	form.Set("steamid", account.SteamID)
	return c.postJSON(ctx, c.apiURL+"/ISteamWebUserPresenceOAuth/Logoff/v0001", form, nil)
}

// HasPhone reports whether the account has a phone number linked, which
// Steam requires for mobile authenticator enrollment.
func (c *Client) HasPhone(ctx context.Context, sessionID string) (bool, error) {
	values := url.Values{}
	values.Set("op", "check")
	values.Set("sessionid", sessionID)

	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.communityURL+"/phoneajax", strings.NewReader(values.Encode()))
	if err != nil {
		return false, fmt.Errorf("steam: building phone check request: %w", err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("User-Agent", userAgent)
	request.Header.Set("X-Requested-With", "com.valvesoftware.android.steam.community")

	response, err := c.httpClient.Do(request)
	if err != nil {
		return false, fmt.Errorf("steam: checking phone: %w", err)
	}
	defer func() { _ = response.Body.Close() }()

	var payload struct {
		HasPhone bool `json:"has_phone"`
	}
	if err := decodeJSONBody(response, &payload); err != nil {
		return false, fmt.Errorf("steam: decoding phone check: %w", err)
	}
	return payload.HasPhone, nil
}

// postJSON posts a form to a Steam Web API endpoint and decodes the JSON
// envelope.
func (c *Client) postJSON(ctx context.Context, endpoint string, form url.Values, target any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("steam: building request: %w", err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("User-Agent", userAgent)

	response, err := c.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("steam: request to %s: %w", endpoint, err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("steam: %s returned %s", endpoint, response.Status)
	}
	if target == nil {
		return nil
	}
	if err := decodeJSONBody(response, target); err != nil {
		return fmt.Errorf("steam: decoding response from %s: %w", endpoint, err)
	}
	return nil
}

// DecodeBase64Secret decodes a base64 secret from an enrollment response.
func DecodeBase64Secret(secret string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(secret)
	if err != nil {
		return nil, fmt.Errorf("steam: decoding secret: %w", err)
	}
	return decoded, nil
}
