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
	// ErrAuthenticatorPresent reports an account that already has a mobile
	// authenticator linked (status 29).
	ErrAuthenticatorPresent = errors.New("steam: an authenticator is already linked to the account")
)

const (
	// finalizeMaxAttempts is the default retry budget for the finalize
	// step; each retry advances the authenticator time by one period.
	finalizeMaxAttempts = 30
	// finalizeRetryStepSeconds advances the authenticator time per retry.
	finalizeRetryStepSeconds = 30
	// Enrollment statuses from ITwoFactorService.
	enrollmentStatusOK            = 1
	enrollmentStatusNoPhone       = 2
	enrollmentStatusAuthenticator = 29
	enrollmentStatusCodeMismatch  = 88
	enrollmentStatusActivationBad = 89

	// Next steps from ETwoFactorNextStep that take a code.
	enrollmentStepEnterSMSCode   = 2
	enrollmentStepEnterEmailCode = 3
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
	// NextStep is Steam's ETwoFactorNextStep: 2 asks for an SMS
	// activation code, 3 for an email code, other values need no code.
	NextStep int
}

// PhoneNumberResult reports a started phone number registration. The
// caller confirms it through the link Steam sends to
// ConfirmationEmailAddress.
type PhoneNumberResult struct {
	ConfirmationEmailAddress string
	PhoneNumberFormatted     string
}

// AddAuthenticator registers a new Steam mobile authenticator with the given
// device identifier ("android:<uuid>"). The account must be signed in and
// have a verified phone number linked for the SMS activation step.
func (c *Client) AddAuthenticator(ctx context.Context, deviceIdentifier string) (*EnrollmentResult, error) {
	if strings.TrimSpace(deviceIdentifier) == "" {
		return nil, errors.New("steam: empty device identifier")
	}

	account := c.Account()
	form := url.Values{}
	form.Set("steamid", account.SteamID)
	form.Set("authenticator_type", "1")
	form.Set("device_identifier", deviceIdentifier)
	form.Set("sms_phone_id", "1")
	form.Set("version", "2")
	form.Set("authenticator_time", strconv.FormatInt(c.serverSeconds(), 10))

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
			NextStep       int    `json:"next_step"`
		} `json:"response"`
	}
	if err := c.postService(ctx, "ITwoFactorService", "AddAuthenticator", form, &payload); err != nil {
		return nil, err
	}

	response := payload.Response
	switch response.Status {
	case enrollmentStatusNoPhone:
		return nil, ErrPhoneRequired
	case enrollmentStatusAuthenticator:
		return nil, ErrAuthenticatorPresent
	}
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
		NextStep:       response.NextStep,
	}

	// The shared secret doubles as the HMAC key of the Steam Guard codes
	// during finalization; accept it in base64 form. The next step decides
	// whether the activation code comes from an SMS or from an email.
	c.mu.Lock()
	c.account.SteamID = result.SteamID
	c.account.IdentitySecret = result.IdentitySecret
	c.enrollmentStep = response.NextStep
	c.mu.Unlock()

	return result, nil
}

// FinalizeEnrollment completes the enrollment with the SMS activation code.
// codeFor returns a full Steam Guard code for a server time in seconds;
// retries bounds the time-drift retries; zero uses 30.
func (c *Client) FinalizeEnrollment(ctx context.Context, activationCode string, codeFor func(unixSeconds int64) (string, error), retries int) error {
	account := c.Account()
	if account.AccessToken == "" || account.SteamID == "" {
		return ErrNotLoggedIn
	}
	if retries <= 0 {
		retries = finalizeMaxAttempts
	}

	c.mu.Lock()
	step := c.enrollmentStep
	c.mu.Unlock()
	validateSMS := "0"
	if step == enrollmentStepEnterSMSCode {
		validateSMS = "1"
	}

	authenticatorTime := c.serverSeconds()
	for attempt := 0; attempt < retries; attempt++ {
		code, err := codeFor(authenticatorTime)
		if err != nil {
			return fmt.Errorf("steam: generating authenticator code: %w", err)
		}

		form := url.Values{}
		form.Set("steamid", account.SteamID)
		form.Set("authenticator_code", code)
		form.Set("authenticator_time", strconv.FormatInt(authenticatorTime, 10))
		form.Set("activation_code", activationCode)
		form.Set("validate_sms_code", validateSMS)

		var payload struct {
			Response struct {
				Success  bool `json:"success"`
				WantMore bool `json:"want_more"`
				Status   int  `json:"status"`
			} `json:"response"`
		}
		if err := c.postService(ctx, "ITwoFactorService", "FinalizeAddAuthenticator", form, &payload); err != nil {
			return err
		}

		switch {
		case payload.Response.Status == enrollmentStatusActivationBad:
			return ErrActivationCodeRejected
		case payload.Response.Status == enrollmentStatusCodeMismatch:
			// The code did not advance with Steam's clock; retry.
		case payload.Response.Success && !payload.Response.WantMore:
			return nil
		case !payload.Response.Success:
			return fmt.Errorf("steam: finalizing the authenticator failed (status %d)", payload.Response.Status)
		}
		authenticatorTime += finalizeRetryStepSeconds
	}
	return ErrEnrollmentIncomplete
}

// SendEnrollmentEmail asks Steam to send the "authenticator added"
// confirmation email (email_type 2).
func (c *Client) SendEnrollmentEmail(ctx context.Context) error {
	account := c.Account()
	if account.AccessToken == "" || account.SteamID == "" {
		return ErrNotLoggedIn
	}

	form := url.Values{}
	form.Set("steamid", account.SteamID)
	form.Set("email_type", "2")

	var payload struct {
		Response struct {
			Result int `json:"eresult"`
		} `json:"response"`
	}
	return c.postService(ctx, "ITwoFactorService", "SendEmail", form, &payload)
}

// SetPhoneNumber starts adding phoneNumber (E.164 digits without the
// country code) to the account, registered in countryCode (for example
// "DE"). Steam emails a confirmation link to ConfirmationEmailAddress;
// call WaitingForPhoneEmail until it has been clicked, then
// SendPhoneVerificationCode and VerifyPhoneWithCode.
func (c *Client) SetPhoneNumber(ctx context.Context, phoneNumber, countryCode string) (*PhoneNumberResult, error) {
	if strings.TrimSpace(phoneNumber) == "" || strings.TrimSpace(countryCode) == "" {
		return nil, errors.New("steam: a phone number and country code are required")
	}

	form := url.Values{}
	form.Set("phone_number", strings.TrimSpace(phoneNumber))
	form.Set("phone_country_code", strings.TrimSpace(countryCode))

	var payload struct {
		Response struct {
			ConfirmationEmailAddress string `json:"confirmation_email_address"`
			PhoneNumberFormatted     string `json:"phone_number_formatted"`
		} `json:"response"`
	}
	if err := c.postService(ctx, "IPhoneService", "SetAccountPhoneNumber", form, &payload); err != nil {
		return nil, err
	}
	return &PhoneNumberResult{
		ConfirmationEmailAddress: payload.Response.ConfirmationEmailAddress,
		PhoneNumberFormatted:     payload.Response.PhoneNumberFormatted,
	}, nil
}

// WaitingForPhoneEmail reports whether Steam still waits for the
// confirmation email to be clicked, and how many seconds to wait before
// asking again.
func (c *Client) WaitingForPhoneEmail(ctx context.Context) (awaiting bool, secondsToWait int, err error) {
	var payload struct {
		Response struct {
			AwaitingEmailConfirmation bool `json:"awaiting_email_confirmation"`
			SecondsToWait             int  `json:"seconds_to_wait"`
		} `json:"response"`
	}
	if err := c.postService(ctx, "IPhoneService", "IsAccountWaitingForEmailConfirmation", nil, &payload); err != nil {
		return false, 0, err
	}
	return payload.Response.AwaitingEmailConfirmation, payload.Response.SecondsToWait, nil
}

// SendPhoneVerificationCode asks Steam to send the SMS verification code.
func (c *Client) SendPhoneVerificationCode(ctx context.Context) error {
	return c.postService(ctx, "IPhoneService", "SendPhoneVerificationCode", nil, nil)
}

// VerifyPhoneWithCode checks the SMS code Steam sent.
func (c *Client) VerifyPhoneWithCode(ctx context.Context, code string) error {
	if strings.TrimSpace(code) == "" {
		return errors.New("steam: empty phone verification code")
	}

	form := url.Values{}
	form.Set("code", strings.TrimSpace(code))
	return c.postService(ctx, "IPhoneService", "VerifyAccountPhoneWithCode", form, nil)
}

// postService posts one Steam Web API service method with the account's
// access token in the query, as the current clients do, and decodes its
// JSON envelope.
func (c *Client) postService(ctx context.Context, service, method string, form url.Values, target any) error {
	account := c.Account()
	if account.AccessToken == "" || account.SteamID == "" {
		return ErrNotLoggedIn
	}

	query := url.Values{}
	query.Set("access_token", account.AccessToken)
	endpoint := c.apiURL + "/" + service + "/" + method + "/v1/?" + query.Encode()

	if form == nil {
		form = url.Values{}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("steam: building %s request: %w", method, err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("User-Agent", userAgent)

	response, err := c.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("steam: %s request: %w", method, err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("steam: %s returned %s", method, response.Status)
	}
	if target == nil {
		return nil
	}
	if err := decodeJSONBody(response, target); err != nil {
		return fmt.Errorf("steam: decoding %s response: %w", method, err)
	}
	return nil
}

// serverSeconds returns the current Steam server time in seconds.
func (c *Client) serverSeconds() int64 {
	c.mu.Lock()
	account := c.account
	now := c.now
	c.mu.Unlock()
	return (now().UnixMilli() + account.ServerTimeDiff) / 1000
}

// DecodeBase64Secret decodes a base64 secret from an enrollment response.
func DecodeBase64Secret(secret string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(secret)
	if err != nil {
		return nil, fmt.Errorf("steam: decoding secret: %w", err)
	}
	return decoded, nil
}
