// Package steam implements Steam mobile login, session refresh and trade
// confirmation operations for an imported Steam authenticator.
package steam

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// defaultCommunityURL is the Steam Community base URL.
	defaultCommunityURL = "https://steamcommunity.com"
	// defaultAPIURL is the Steam Web API base URL.
	defaultAPIURL = "https://api.steampowered.com"
	// userAgent is the current Android Steam app user agent.
	userAgent = "Dalvik/2.1.0 (Linux; U; Android 9; Valve Steam App Version/3)"
	// mobileClientCookies marks requests as the Android mobile client.
	mobileClientCookies = "mobileClient=android; mobileClientVersion=777777 3.6.4"
)

// Login and confirmation errors.
var (
	ErrInvalidCredentials = errors.New("steam: invalid username or password")
	ErrTwoFactorRequired  = errors.New("steam: two-factor code required or rejected")
	ErrCaptchaRequired    = errors.New("steam: captcha required")
	ErrEmailAuthRequired  = errors.New("steam: email authentication required")
	ErrNotLoggedIn        = errors.New("steam: not logged in")
	// ErrSteamRejected reports an opaque rejection: an empty or null
	// response body, as Steam sends under risk control.
	ErrSteamRejected = errors.New("steam: request rejected by Steam (risk control or invalid session)")
)

// Action selects what the poller does with new confirmations.
type Action string

const (
	// ActionNotify reports new confirmations without acting on them.
	ActionNotify Action = "notify"
	// ActionAutoConfirm accepts new confirmations and reports them.
	ActionAutoConfirm Action = "autoconfirm"
	// ActionSilent accepts new confirmations silently.
	ActionSilent Action = "silent"
)

// Config configures a Client. Empty URLs use the real Steam services.
type Config struct {
	CommunityURL string
	APIURL       string
	HTTPClient   *http.Client
	// Proxy selects the proxy for the default HTTP client. Nil keeps the
	// system proxy.
	Proxy func(*http.Request) (*url.URL, error)
}

// Account is the persisted Steam authenticator state.
type Account struct {
	SteamID        string
	AccessToken    string
	RefreshToken   string
	IdentitySecret string
	DeviceID       string
	ServerTimeDiff int64
}

// LoginResult reports a successful login.
type LoginResult struct {
	SteamID      string
	AccessToken  string
	RefreshToken string
}

// Confirmation is one pending trade or market confirmation.
type Confirmation struct {
	ID        string
	Key       string
	CreatorID string
	Type      string
	IconURL   string
	Title     string
	Summary   []string
}

// Secondary joins the summary lines for a one-line row description.
func (c Confirmation) Secondary() string {
	return strings.Join(c.Summary, " · ")
}

// UnmarshalJSON decodes one mobile confirmation list entry. Steam sends
// the identifiers as numbers and the type as an enum name.
func (c *Confirmation) UnmarshalJSON(data []byte) error {
	var entry struct {
		ID        json.RawMessage `json:"id"`
		Nonce     json.RawMessage `json:"nonce"`
		CreatorID json.RawMessage `json:"creator_id"`
		Type      json.RawMessage `json:"type"`
		Icon      string          `json:"icon"`
		Headline  string          `json:"headline"`
		Summary   []string        `json:"summary"`
	}
	if err := json.Unmarshal(data, &entry); err != nil {
		return err
	}
	c.ID = scalarText(entry.ID)
	c.Key = scalarText(entry.Nonce)
	c.CreatorID = scalarText(entry.CreatorID)
	c.Type = scalarText(entry.Type)
	c.IconURL = entry.Icon
	c.Title = entry.Headline
	c.Summary = entry.Summary
	return nil
}

// scalarText returns the text of a JSON string or number.
func scalarText(raw json.RawMessage) string {
	text := string(bytes.TrimSpace(raw))
	if text == "" || text == "null" {
		return ""
	}
	if len(text) >= 2 && text[0] == '"' && text[len(text)-1] == '"' {
		var value string
		if err := json.Unmarshal(raw, &value); err == nil {
			return value
		}
	}
	return text
}

// Client talks to the Steam Community mobile endpoints.
type Client struct {
	communityURL string
	apiURL       string
	httpClient   *http.Client
	now          func() time.Time

	mu             sync.Mutex
	account        Account
	sessionID      string
	enrollmentStep int
}

// New creates a client.
func New(cfg Config) *Client {
	client := &Client{
		communityURL: strings.TrimRight(cfg.CommunityURL, "/"),
		apiURL:       strings.TrimRight(cfg.APIURL, "/"),
		httpClient:   cfg.HTTPClient,
		now:          time.Now,
		sessionID:    randomSessionID(),
	}
	if client.communityURL == "" {
		client.communityURL = defaultCommunityURL
	}
	if client.apiURL == "" {
		client.apiURL = defaultAPIURL
	}
	if client.httpClient == nil {
		transport := &http.Transport{Proxy: cfg.Proxy}
		client.httpClient = &http.Client{Transport: transport, Timeout: 30 * time.Second}
	}
	return client
}

// SetAccount replaces the persisted account state.
func (c *Client) SetAccount(account Account) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.account = account
}

// Account returns the current account state.
func (c *Client) Account() Account {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.account
}

// SetClock replaces the time source, for tests.
func (c *Client) SetClock(now func() time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = now
}

// ServerTimeDiff returns the last measured server time offset in
// milliseconds.
func (c *Client) ServerTimeDiff() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.account.ServerTimeDiff
}

// TimeHash computes the base64 HMAC-SHA1 time hash for a server time.
func TimeHash(identitySecret string, serverTime int64, tag string) (string, error) {
	if identitySecret == "" {
		return "", errors.New("steam: empty identity secret")
	}
	key, err := base64.StdEncoding.DecodeString(identitySecret)
	if err != nil {
		return "", fmt.Errorf("steam: decoding identity secret: %w", err)
	}

	var message []byte
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(serverTime))
	message = append(message, counter[:]...)
	message = append(message, []byte(tag)...)

	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(message)
	return base64.StdEncoding.EncodeToString(mac.Sum(nil)), nil
}

const (
	// authServicePrefix is the unified Web API path prefix of the
	// IAuthenticationService methods.
	authServicePrefix = "/IAuthenticationService/"
	// websiteID identifies the login as one for the official mobile app.
	websiteID = "Mobile"
	// platformTypeMobileApp is k_EAuthTokenPlatformType_MobileApp.
	platformTypeMobileApp = 3
	// persistencePersistent is k_ESessionPersistence_Persistent.
	persistencePersistent = 1
	// osTypeAndroid9 is Steam's EOSType for Android 9, the platform the
	// official mobile app reports.
	osTypeAndroid9 = -500
	// gamingDeviceTypePhone marks the device as a phone.
	gamingDeviceTypePhone = 1

	// Session guard types from EAuthSessionGuardType that take a code.
	guardTypeEmailCode  = 2
	guardTypeDeviceCode = 3

	// EResult values returned in the x-eresult header.
	eresultOK                          = 1
	eresultInvalidPassword             = 5
	eresultAccessDenied                = 15
	eresultExpired                     = 27
	eresultInvalidLoginAuthCode        = 65
	eresultExpiredLoginAuthCode        = 71
	eresultRateLimitExceeded           = 84
	eresultAccountLoginDeniedTwoFactor = 85
	eresultAccountLoginDeniedThrottle  = 87
)

// flexibleUint64 decodes a uint64 that Steam sends as a JSON number or a
// JSON string and re-encodes it as a JSON string.
type flexibleUint64 string

// UnmarshalJSON accepts both spellings Steam uses for 64-bit identifiers.
func (v *flexibleUint64) UnmarshalJSON(data []byte) error {
	text := string(bytes.TrimSpace(data))
	if len(text) >= 2 && text[0] == '"' && text[len(text)-1] == '"' {
		text = text[1 : len(text)-1]
	}
	if text == "null" || text == "" {
		*v = ""
		return nil
	}
	if _, err := strconv.ParseUint(text, 10, 64); err != nil {
		return fmt.Errorf("steam: invalid identifier %q: %w", text, err)
	}
	*v = flexibleUint64(text)
	return nil
}

// MarshalJSON writes the identifier as a JSON string, which preserves
// every digit of a uint64 that a JSON number would round.
func (v flexibleUint64) MarshalJSON() ([]byte, error) {
	if v == "" {
		return []byte("null"), nil
	}
	return json.Marshal(string(v))
}

// passwordKey is the RSA key and timestamp used to encrypt the password.
type passwordKey struct {
	modulus   string
	exponent  string
	timestamp flexibleUint64
}

// allowedConfirmation is one Steam Guard step of a login session.
type allowedConfirmation struct {
	ConfirmationType int `json:"confirmation_type"`
}

// beginAuthResponse is the state of a started credential login.
type beginAuthResponse struct {
	ClientID             flexibleUint64        `json:"client_id"`
	RequestID            string                `json:"request_id"`
	Interval             float64               `json:"interval"`
	AllowedConfirmations []allowedConfirmation `json:"allowed_confirmations"`
	SteamID              flexibleUint64        `json:"steamid"`
}

// LoginSession is a started credential login, waiting for its Steam
// Guard step and then for the session tokens. It lets an interface ask
// the user for the Steam Guard code between BeginLogin and Poll.
type LoginSession struct {
	client        *Client
	steamID       flexibleUint64
	clientID      flexibleUint64
	requestID     string
	interval      time.Duration
	confirmations []int
}

// BeginLogin starts a credential login and returns the session before any
// Steam Guard code is submitted.
func (c *Client) BeginLogin(ctx context.Context, username, password string) (*LoginSession, error) {
	key, err := c.fetchPasswordKey(ctx, username)
	if err != nil {
		return nil, err
	}

	encryptedPassword, err := encryptPassword(password, key.modulus, key.exponent)
	if err != nil {
		return nil, err
	}

	var begin beginAuthResponse
	input := map[string]any{
		"device_friendly_name": "Totem",
		"account_name":         username,
		"encrypted_password":   encryptedPassword,
		"encryption_timestamp": key.timestamp,
		"remember_login":       true,
		"platform_type":        platformTypeMobileApp,
		"persistence":          persistencePersistent,
		"website_id":           websiteID,
		"device_details": map[string]any{
			"device_friendly_name": "Totem",
			"platform_type":        platformTypeMobileApp,
			"os_type":              osTypeAndroid9,
			"gaming_device_type":   gamingDeviceTypePhone,
		},
		"language":  0,
		"qos_level": 2,
	}
	if err := c.authServiceRequest(ctx, "BeginAuthSessionViaCredentials", input, &begin, nil); err != nil {
		return nil, err
	}
	if begin.SteamID == "" {
		return nil, errors.New("steam: login response is missing the Steam ID")
	}

	interval := time.Duration(begin.Interval * float64(time.Second))
	if interval <= 0 {
		interval = 5 * time.Second
	}
	confirmations := make([]int, 0, len(begin.AllowedConfirmations))
	for _, confirmation := range begin.AllowedConfirmations {
		confirmations = append(confirmations, confirmation.ConfirmationType)
	}
	return &LoginSession{
		client:        c,
		steamID:       begin.SteamID,
		clientID:      begin.ClientID,
		requestID:     begin.RequestID,
		interval:      interval,
		confirmations: confirmations,
	}, nil
}

// SteamID reports the account's Steam ID.
func (s *LoginSession) SteamID() string {
	return string(s.steamID)
}

// Confirmations lists the allowed EAuthSessionGuardType values of the
// session.
func (s *LoginSession) Confirmations() []int {
	return append([]int(nil), s.confirmations...)
}

// RequiredCodeType reports the Steam Guard code the session needs: 3 for
// a device code, 2 for an email code, 0 when no code is needed (the
// confirmation is approved outside the app, or none is required).
func (s *LoginSession) RequiredCodeType() int {
	guard := 0
	for _, confirmation := range s.confirmations {
		switch confirmation {
		case guardTypeDeviceCode:
			guard = guardTypeDeviceCode
		case guardTypeEmailCode:
			if guard != guardTypeDeviceCode {
				guard = guardTypeEmailCode
			}
		}
	}
	return guard
}

// SubmitCode submits a Steam Guard code for the session.
func (s *LoginSession) SubmitCode(ctx context.Context, code string) error {
	guard := s.RequiredCodeType()
	if guard == 0 {
		return errors.New("steam: this login asks for no Steam Guard code")
	}
	code = strings.TrimSpace(code)
	if code == "" {
		if guard == guardTypeEmailCode {
			return ErrEmailAuthRequired
		}
		return ErrTwoFactorRequired
	}

	input := map[string]any{
		"client_id": s.clientID,
		"steamid":   s.steamID,
		"code":      code,
		"code_type": guard,
	}
	return s.client.authServiceRequest(ctx, "UpdateAuthSessionWithSteamGuardCode", input, nil, nil)
}

// Poll waits until Steam issues the session tokens and returns the login
// result, storing the tokens in the client account.
func (s *LoginSession) Poll(ctx context.Context) (*LoginResult, error) {
	accessToken, refreshToken, err := s.pollTokens(ctx)
	if err != nil {
		return nil, err
	}

	steamID := string(s.steamID)
	c := s.client
	c.mu.Lock()
	c.account.SteamID = steamID
	c.account.AccessToken = accessToken
	c.account.RefreshToken = refreshToken
	c.mu.Unlock()

	if accessToken == "" {
		if err := c.renewAccessToken(ctx); err != nil {
			return nil, err
		}
		account := c.Account()
		accessToken = account.AccessToken
		refreshToken = account.RefreshToken
	}
	if accessToken == "" {
		return nil, errors.New("steam: login response is missing the access token")
	}
	return &LoginResult{SteamID: steamID, AccessToken: accessToken, RefreshToken: refreshToken}, nil
}

// pollTokens waits until Steam issues the session tokens.
func (s *LoginSession) pollTokens(ctx context.Context) (accessToken, refreshToken string, err error) {
	for {
		var payload struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
		}
		input := map[string]any{
			"client_id":  s.clientID,
			"request_id": s.requestID,
		}
		if err := s.client.authServiceRequest(ctx, "PollAuthSessionStatus", input, &payload, nil); err != nil {
			return "", "", err
		}
		if payload.AccessToken != "" || payload.RefreshToken != "" {
			return payload.AccessToken, payload.RefreshToken, nil
		}

		select {
		case <-ctx.Done():
			return "", "", fmt.Errorf("steam: waiting for Steam login: %w", ctx.Err())
		case <-time.After(s.interval):
		}
	}
}

// Login performs the credential login through IAuthenticationService.
// codeFn returns the current Steam Guard code and is called only when a
// confirmation needs one.
func (c *Client) Login(ctx context.Context, username, password string, codeFn func() (string, error)) (*LoginResult, error) {
	session, err := c.BeginLogin(ctx, username, password)
	if err != nil {
		return nil, err
	}
	if session.RequiredCodeType() != 0 {
		code, err := codeFn()
		if err != nil {
			return nil, fmt.Errorf("steam: generating Steam Guard code: %w", err)
		}
		if err := session.SubmitCode(ctx, code); err != nil {
			return nil, err
		}
	}
	return session.Poll(ctx)
}

// renewAccessToken exchanges the refresh token for a new access token.
func (c *Client) renewAccessToken(ctx context.Context) error {
	c.mu.Lock()
	steamID := c.account.SteamID
	accessToken := c.account.AccessToken
	refreshToken := c.account.RefreshToken
	c.mu.Unlock()
	if steamID == "" || refreshToken == "" {
		return ErrNotLoggedIn
	}

	var payload struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	input := map[string]any{
		"refresh_token": refreshToken,
		"steamid":       steamID,
		"renewal_type":  0,
	}
	if err := c.authServiceRequest(ctx, "GenerateAccessTokenForApp", input, &payload, &accessToken); err != nil {
		return err
	}
	if payload.AccessToken == "" {
		return errors.New("steam: token renewal returned no access token")
	}

	c.mu.Lock()
	c.account.AccessToken = payload.AccessToken
	if payload.RefreshToken != "" {
		c.account.RefreshToken = payload.RefreshToken
	}
	c.mu.Unlock()
	return nil
}

// fetchPasswordKey retrieves the RSA key for encrypting the password.
func (c *Client) fetchPasswordKey(ctx context.Context, username string) (*passwordKey, error) {
	query := url.Values{}
	query.Set("account_name", username)

	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.apiURL+authServicePrefix+"GetPasswordRSAPublicKey/v1/?"+query.Encode(), nil)
	if err != nil {
		return nil, fmt.Errorf("steam: building RSA key request: %w", err)
	}
	request.Header.Set("User-Agent", userAgent)

	response, err := c.httpClient.Do(request)
	if err != nil {
		return nil, fmt.Errorf("steam: RSA key request: %w", err)
	}
	defer func() { _ = response.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("steam: reading RSA key response: %w", err)
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil, ErrSteamRejected
	}
	if err := steamAuthError(eresultOf(response), errorMessageOf(response)); err != nil {
		return nil, err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("steam: RSA key request: status %s", response.Status)
	}

	var payload struct {
		Response struct {
			PublicKeyMod string         `json:"publickey_mod"`
			PublicKeyExp string         `json:"publickey_exp"`
			Timestamp    flexibleUint64 `json:"timestamp"`
		} `json:"response"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("steam: decoding RSA key response: %w", err)
	}
	if payload.Response.PublicKeyMod == "" || payload.Response.PublicKeyExp == "" {
		return nil, errors.New("steam: RSA key unavailable")
	}
	return &passwordKey{
		modulus:   payload.Response.PublicKeyMod,
		exponent:  payload.Response.PublicKeyExp,
		timestamp: payload.Response.Timestamp,
	}, nil
}

// authServiceRequest calls one IAuthenticationService method with
// input_json and decodes the response envelope. accessToken is sent as
// the access_token query parameter when the method takes one, even when
// its value is empty (as Steam's own clients do after a refresh-token
// login).
func (c *Client) authServiceRequest(ctx context.Context, method string, input any, target any, accessToken *string) error {
	payload, err := json.Marshal(input)
	if err != nil {
		return fmt.Errorf("steam: encoding %s request: %w", method, err)
	}

	form := url.Values{}
	form.Set("input_json", string(payload))
	requestURL := c.apiURL + authServicePrefix + method + "/v1/"
	if accessToken != nil {
		query := url.Values{}
		query.Set("access_token", *accessToken)
		requestURL += "?" + query.Encode()
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, requestURL, strings.NewReader(form.Encode()))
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

	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("steam: reading %s response: %w", method, err)
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		// Steam answers empty or null bodies under risk control.
		return ErrSteamRejected
	}
	if err := steamAuthError(eresultOf(response), errorMessageOf(response)); err != nil {
		return err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("steam: %s request: status %s", method, response.Status)
	}

	var envelope struct {
		Response json.RawMessage `json:"response"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return fmt.Errorf("steam: decoding %s response: %w", method, err)
	}
	if target != nil && len(envelope.Response) > 0 && string(envelope.Response) != "null" {
		if err := json.Unmarshal(envelope.Response, target); err != nil {
			return fmt.Errorf("steam: decoding %s response: %w", method, err)
		}
	}
	return nil
}

// eresultOf returns the EResult of a service response; an absent header is
// treated as success.
func eresultOf(response *http.Response) int {
	value := strings.TrimSpace(response.Header.Get("x-eresult"))
	if value == "" {
		return eresultOK
	}
	eresult, err := strconv.Atoi(value)
	if err != nil {
		return 0
	}
	return eresult
}

// errorMessageOf returns the URL-decoded x-error_message header.
func errorMessageOf(response *http.Response) string {
	message := response.Header.Get("x-error_message")
	if unescaped, err := url.QueryUnescape(message); err == nil {
		return unescaped
	}
	return message
}

// steamAuthError maps an EResult to a login error.
func steamAuthError(eresult int, message string) error {
	switch eresult {
	case eresultOK, 0:
		return nil
	case eresultInvalidPassword:
		return ErrInvalidCredentials
	case eresultInvalidLoginAuthCode, eresultExpiredLoginAuthCode, eresultAccountLoginDeniedTwoFactor:
		return ErrTwoFactorRequired
	case eresultAccessDenied, eresultExpired:
		return ErrSteamRejected
	case eresultRateLimitExceeded, eresultAccountLoginDeniedThrottle:
		return ErrSteamRejected
	default:
		if message != "" {
			return fmt.Errorf("steam: login failed: %s", message)
		}
		return fmt.Errorf("steam: login failed (eresult %d)", eresult)
	}
}

// encryptPassword encrypts the password with RSA PKCS#1 v1.5.
func encryptPassword(password, modulusHex, exponentHex string) (string, error) {
	modulus, ok := new(big.Int).SetString(modulusHex, 16)
	if !ok {
		return "", errors.New("steam: invalid RSA modulus")
	}
	exponentValue, err := strconv.ParseInt(exponentHex, 16, 64)
	if err != nil {
		return "", fmt.Errorf("steam: invalid RSA exponent: %w", err)
	}

	publicKey := &rsa.PublicKey{N: modulus, E: int(exponentValue)}
	//nolint:staticcheck // The Steam mobile login protocol requires PKCS#1 v1.5.
	encrypted, err := rsa.EncryptPKCS1v15(rand.Reader, publicKey, []byte(password))
	if err != nil {
		return "", fmt.Errorf("steam: encrypting password: %w", err)
	}
	return base64.StdEncoding.EncodeToString(encrypted), nil
}

// RefreshSession ensures the access token is usable, renewing it from the
// refresh token when it is missing or expired. Since Steam's current web
// sessions accept the access token itself in the steamLoginSecure cookie,
// no session exchange request is needed.
func (c *Client) RefreshSession(ctx context.Context) error {
	account := c.Account()
	if account.AccessToken != "" {
		if expiry, ok := accessTokenExpiry(account.AccessToken); ok &&
			c.now().Add(time.Minute).Before(expiry) {
			return nil
		}
	}
	if account.RefreshToken == "" {
		return ErrNotLoggedIn
	}
	return c.renewAccessToken(ctx)
}

// RenewSession exchanges the refresh token for a fresh access token even
// when the stored one has not expired yet, as when Steam stopped accepting
// it before its expiry.
func (c *Client) RenewSession(ctx context.Context) error {
	if c.Account().RefreshToken == "" {
		return ErrNotLoggedIn
	}
	return c.renewAccessToken(ctx)
}

// accessTokenExpiry returns the expiry of a JWT access token; ok is false
// for tokens that are not JWTs.
func accessTokenExpiry(token string) (expiry time.Time, ok bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Exp == 0 {
		return time.Time{}, false
	}
	return time.Unix(claims.Exp, 0), true
}

// randomSessionID returns a random session identifier for the community
// cookies.
func randomSessionID() string {
	buffer := make([]byte, 16)
	if _, err := rand.Read(buffer); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(buffer)
}

// SyncTime measures the server time offset through the QueryTime API. A
// failed sync keeps the previous offset.
func (c *Client) SyncTime(ctx context.Context) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.apiURL+"/ITwoFactorService/QueryTime/v1/", nil)
	if err != nil {
		return fmt.Errorf("steam: building time request: %w", err)
	}

	response, err := c.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("steam: querying server time: %w", err)
	}
	defer func() { _ = response.Body.Close() }()

	var payload struct {
		Response struct {
			ServerTime string `json:"server_time"`
		} `json:"response"`
	}
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		return fmt.Errorf("steam: decoding time response: %w", err)
	}
	serverSeconds, err := strconv.ParseInt(payload.Response.ServerTime, 10, 64)
	if err != nil {
		return fmt.Errorf("steam: invalid server time %q", payload.Response.ServerTime)
	}

	c.mu.Lock()
	diff := serverSeconds*1000 - c.now().UnixMilli()
	c.account.ServerTimeDiff = diff
	c.mu.Unlock()
	return nil
}

// confirmationParams builds the signed query parameters of one
// confirmation request. The HMAC tag is "conf" for listing and
// "accept"/"reject" for mutations.
func (c *Client) confirmationParams(tag string) (url.Values, error) {
	c.mu.Lock()
	account := c.account
	now := c.now
	c.mu.Unlock()

	if account.SteamID == "" || account.AccessToken == "" {
		return nil, ErrNotLoggedIn
	}
	if account.DeviceID == "" || account.IdentitySecret == "" {
		return nil, errors.New("steam: confirmation signing secrets are missing")
	}

	serverSeconds := (now().UnixMilli() + account.ServerTimeDiff) / 1000
	hash, err := TimeHash(account.IdentitySecret, serverSeconds, tag)
	if err != nil {
		return nil, err
	}

	params := url.Values{}
	params.Set("p", account.DeviceID)
	params.Set("a", account.SteamID)
	params.Set("k", hash)
	params.Set("t", strconv.FormatInt(serverSeconds, 10))
	params.Set("m", "react")
	params.Set("tag", tag)
	return params, nil
}

// confirmationCookies builds the community session cookies. The current
// mobile client authenticates with the access token itself in the
// steamLoginSecure cookie.
func (c *Client) confirmationCookies() string {
	c.mu.Lock()
	account := c.account
	sessionID := c.sessionID
	c.mu.Unlock()

	login := account.SteamID + "%7C%7C" + url.QueryEscape(account.AccessToken)
	return "steamLoginSecure=" + login + "; sessionid=" + sessionID + "; " + mobileClientCookies
}

// ListConfirmations fetches the pending confirmations.
func (c *Client) ListConfirmations(ctx context.Context) ([]Confirmation, error) {
	params, err := c.confirmationParams("conf")
	if err != nil {
		return nil, err
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.communityURL+"/mobileconf/getlist?"+params.Encode(), nil)
	if err != nil {
		return nil, fmt.Errorf("steam: building confirmation list request: %w", err)
	}
	request.Header.Set("User-Agent", userAgent)
	request.Header.Set("X-Requested-With", "com.valvesoftware.android.steam.community")
	request.Header.Set("Cookie", c.confirmationCookies())

	response, err := c.httpClient.Do(request)
	if err != nil {
		return nil, fmt.Errorf("steam: listing confirmations: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("steam: listing confirmations: status %s", response.Status)
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("steam: reading confirmation list: %w", err)
	}
	return ParseConfirmations(body)
}

// ParseConfirmations decodes the JSON confirmation list.
func ParseConfirmations(body []byte) ([]Confirmation, error) {
	var payload struct {
		Success       bool           `json:"success"`
		NeedAuth      bool           `json:"needauth"`
		Message       string         `json:"message"`
		Confirmations []Confirmation `json:"conf"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("steam: decoding confirmation list: %w", err)
	}
	if payload.NeedAuth {
		return nil, ErrNotLoggedIn
	}
	if !payload.Success {
		if payload.Message != "" {
			return nil, fmt.Errorf("steam: listing confirmations: %s", payload.Message)
		}
		return nil, errors.New("steam: listing confirmations failed")
	}
	return payload.Confirmations, nil
}

// ConfirmationDetails fetches the HTML details of one confirmation.
func (c *Client) ConfirmationDetails(ctx context.Context, confirmation Confirmation) (string, error) {
	if confirmation.ID == "" {
		return "", errors.New("steam: empty confirmation ID")
	}
	params, err := c.confirmationParams("details")
	if err != nil {
		return "", err
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.communityURL+"/mobileconf/details/"+url.PathEscape(confirmation.ID)+"?"+params.Encode(), nil)
	if err != nil {
		return "", fmt.Errorf("steam: building confirmation details request: %w", err)
	}
	request.Header.Set("User-Agent", userAgent)
	request.Header.Set("X-Requested-With", "com.valvesoftware.android.steam.community")
	request.Header.Set("Cookie", c.confirmationCookies())

	response, err := c.httpClient.Do(request)
	if err != nil {
		return "", fmt.Errorf("steam: loading confirmation details: %w", err)
	}
	defer func() { _ = response.Body.Close() }()

	var payload struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
		HTML    string `json:"html"`
	}
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		return "", fmt.Errorf("steam: decoding confirmation details: %w", err)
	}
	if !payload.Success {
		if payload.Message != "" {
			return "", fmt.Errorf("steam: confirmation details failed: %s", payload.Message)
		}
		return "", errors.New("steam: confirmation details rejected by Steam")
	}
	return payload.HTML, nil
}

// AcceptConfirmation accepts one confirmation (op=allow).
func (c *Client) AcceptConfirmation(ctx context.Context, confirmation Confirmation) error {
	return c.confirmationOperation(ctx, "allow", confirmation)
}

// DenyConfirmation cancels one confirmation (op=cancel).
func (c *Client) DenyConfirmation(ctx context.Context, confirmation Confirmation) error {
	return c.confirmationOperation(ctx, "cancel", confirmation)
}

// confirmationOperation performs the ajaxop request. Mutations sign with
// the "accept" and "reject" tags, not "conf".
func (c *Client) confirmationOperation(ctx context.Context, op string, confirmation Confirmation) error {
	tag := "accept"
	if op == "cancel" {
		tag = "reject"
	}
	params, err := c.confirmationParams(tag)
	if err != nil {
		return err
	}
	params.Set("op", op)
	params.Set("cid", confirmation.ID)
	params.Set("ck", confirmation.Key)

	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.communityURL+"/mobileconf/ajaxop?"+params.Encode(), nil)
	if err != nil {
		return fmt.Errorf("steam: building confirmation request: %w", err)
	}
	request.Header.Set("User-Agent", userAgent)
	request.Header.Set("X-Requested-With", "com.valvesoftware.android.steam.community")
	request.Header.Set("Cookie", c.confirmationCookies())

	response, err := c.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("steam: %s confirmation: %w", op, err)
	}
	defer func() { _ = response.Body.Close() }()

	var payload struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
	}
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		return fmt.Errorf("steam: decoding confirmation response: %w", err)
	}
	if !payload.Success {
		if payload.Message != "" {
			return fmt.Errorf("steam: %s confirmation failed: %s", op, payload.Message)
		}
		return fmt.Errorf("steam: %s confirmation rejected by Steam", op)
	}
	return nil
}

// decodeJSONBody reads a JSON body, mapping empty and null payloads to the
// opaque rejection Steam uses for risk control.
func decodeJSONBody(response *http.Response, target any) error {
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("steam: reading response: %w", err)
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return ErrSteamRejected
	}
	if err := json.Unmarshal(trimmed, target); err != nil {
		return fmt.Errorf("steam: decoding response: %w", err)
	}
	return nil
}
