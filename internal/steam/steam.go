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

	"golang.org/x/net/html"
)

const (
	// defaultCommunityURL is the Steam Community base URL.
	defaultCommunityURL = "https://steamcommunity.com"
	// defaultAPIURL is the Steam Web API base URL.
	defaultAPIURL = "https://api.steampowered.com"
	// userAgent is the Android Steam app user agent.
	userAgent = "Mozilla/5.0 (Linux; U; Android 4.1.1; en-us; Nexus 4 Build/JOP40D) AppleWebKit/534.30 (KHTML, like Gecko) Version/4.0 Mobile Safari/534.30"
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

// Confirmation is one pending trade confirmation.
type Confirmation struct {
	ID        string
	Key       string
	IconURL   string
	Title     string
	Secondary string
	Time      string
}

// Client talks to the Steam Community mobile endpoints.
type Client struct {
	communityURL string
	apiURL       string
	httpClient   *http.Client
	now          func() time.Time

	mu      sync.Mutex
	account Account
}

// New creates a client.
func New(cfg Config) *Client {
	client := &Client{
		communityURL: strings.TrimRight(cfg.CommunityURL, "/"),
		apiURL:       strings.TrimRight(cfg.APIURL, "/"),
		httpClient:   cfg.HTTPClient,
		now:          time.Now,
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

// Login performs the credential login through IAuthenticationService.
// codeFn returns the current Steam Guard code and is called only when a
// confirmation needs one.
func (c *Client) Login(ctx context.Context, username, password string, codeFn func() (string, error)) (*LoginResult, error) {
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

	if err := c.confirmLogin(ctx, &begin, codeFn); err != nil {
		return nil, err
	}

	steamID := string(begin.SteamID)
	if steamID == "" {
		return nil, errors.New("steam: login response is missing the Steam ID")
	}

	accessToken, refreshToken, err := c.pollLogin(ctx, &begin)
	if err != nil {
		return nil, err
	}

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

	return &LoginResult{
		SteamID:      steamID,
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
	}, nil
}

// confirmLogin submits the Steam Guard code the allowed confirmations
// require and leaves other confirmations for polling.
func (c *Client) confirmLogin(ctx context.Context, begin *beginAuthResponse, codeFn func() (string, error)) error {
	guard := 0
	for _, confirmation := range begin.AllowedConfirmations {
		switch confirmation.ConfirmationType {
		case guardTypeDeviceCode:
			guard = guardTypeDeviceCode
		case guardTypeEmailCode:
			if guard != guardTypeDeviceCode {
				guard = guardTypeEmailCode
			}
		}
	}
	if guard != guardTypeDeviceCode && guard != guardTypeEmailCode {
		// A device or email confirmation is approved on the user's device;
		// polling observes it. No guard also needs nothing.
		return nil
	}

	code, err := codeFn()
	if err != nil {
		return fmt.Errorf("steam: generating Steam Guard code: %w", err)
	}
	code = strings.TrimSpace(code)
	if code == "" {
		if guard == guardTypeEmailCode {
			return ErrEmailAuthRequired
		}
		return ErrTwoFactorRequired
	}

	input := map[string]any{
		"client_id": begin.ClientID,
		"steamid":   begin.SteamID,
		"code":      code,
		"code_type": guard,
	}
	return c.authServiceRequest(ctx, "UpdateAuthSessionWithSteamGuardCode", input, nil, nil)
}

// pollLogin waits until Steam issues the session tokens.
func (c *Client) pollLogin(ctx context.Context, begin *beginAuthResponse) (accessToken, refreshToken string, err error) {
	interval := time.Duration(begin.Interval * float64(time.Second))
	if interval <= 0 {
		interval = 5 * time.Second
	}

	for {
		var payload struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
		}
		input := map[string]any{
			"client_id":  begin.ClientID,
			"request_id": begin.RequestID,
		}
		if err := c.authServiceRequest(ctx, "PollAuthSessionStatus", input, &payload, nil); err != nil {
			return "", "", err
		}
		if payload.AccessToken != "" || payload.RefreshToken != "" {
			return payload.AccessToken, payload.RefreshToken, nil
		}

		select {
		case <-ctx.Done():
			return "", "", fmt.Errorf("steam: waiting for Steam login: %w", ctx.Err())
		case <-time.After(interval):
		}
	}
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

// RefreshSession validates the mobile session, renewing an expired access
// token from the refresh token first when available.
func (c *Client) RefreshSession(ctx context.Context) error {
	c.mu.Lock()
	accessToken := c.account.AccessToken
	refreshToken := c.account.RefreshToken
	c.mu.Unlock()

	if accessToken == "" {
		if refreshToken == "" {
			return ErrNotLoggedIn
		}
		if err := c.renewAccessToken(ctx); err != nil {
			return err
		}
		accessToken = c.Account().AccessToken
	}

	err := c.fetchWGToken(ctx, accessToken)
	if err == nil || refreshToken == "" {
		return err
	}

	// The access token may have expired; the refresh token outlives it.
	if renewErr := c.renewAccessToken(ctx); renewErr != nil {
		return err
	}
	return c.fetchWGToken(ctx, c.Account().AccessToken)
}

// fetchWGToken exchanges an access token for the web session tokens.
func (c *Client) fetchWGToken(ctx context.Context, accessToken string) error {
	if accessToken == "" {
		return ErrNotLoggedIn
	}

	form := url.Values{}
	form.Set("access_token", accessToken)

	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.apiURL+"/IMobileAuthService/GetWGToken/v0001", strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("steam: building session request: %w", err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	response, err := c.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("steam: refreshing session: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("steam: refreshing session: status %s", response.Status)
	}

	var payload struct {
		Response struct {
			Token       string `json:"token"`
			TokenSecure string `json:"token_secure"`
		} `json:"response"`
	}
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		return fmt.Errorf("steam: decoding session response: %w", err)
	}
	if payload.Response.Token == "" || payload.Response.TokenSecure == "" {
		return errors.New("steam: session response is incomplete")
	}
	return nil
}

// SyncTime measures the server time offset through the QueryTime API. A
// failed sync keeps the previous offset.
func (c *Client) SyncTime(ctx context.Context) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.apiURL+"/ITwoFactorService/QueryTime/v0001", nil)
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

// confirmationParams builds the shared signed query parameters.
func (c *Client) confirmationParams() (url.Values, int64, error) {
	c.mu.Lock()
	account := c.account
	now := c.now
	c.mu.Unlock()

	if account.SteamID == "" || account.DeviceID == "" {
		return nil, 0, ErrNotLoggedIn
	}
	serverTime := now().UnixMilli() + account.ServerTimeDiff
	serverSeconds := serverTime / 1000

	hash, err := TimeHash(account.IdentitySecret, serverSeconds, "conf")
	if err != nil {
		return nil, 0, err
	}

	params := url.Values{}
	params.Set("p", account.DeviceID)
	params.Set("a", account.SteamID)
	params.Set("k", hash)
	params.Set("t", strconv.FormatInt(serverSeconds, 10))
	params.Set("m", "android")
	params.Set("tag", "conf")
	return params, serverSeconds, nil
}

// ListConfirmations fetches the pending confirmations.
func (c *Client) ListConfirmations(ctx context.Context) ([]Confirmation, error) {
	params, _, err := c.confirmationParams()
	if err != nil {
		return nil, err
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.communityURL+"/mobileconf/conf?"+params.Encode(), nil)
	if err != nil {
		return nil, fmt.Errorf("steam: building confirmation list request: %w", err)
	}
	request.Header.Set("User-Agent", userAgent)
	request.Header.Set("X-Requested-With", "com.valvesoftware.android.steam.community")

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

// ParseConfirmations extracts confirmations from the mobile confirmation
// HTML.
func ParseConfirmations(body []byte) ([]Confirmation, error) {
	document, err := html.Parse(strings.NewReader(string(body)))
	if err != nil {
		return nil, fmt.Errorf("steam: parsing confirmation list: %w", err)
	}

	var confirmations []Confirmation
	var walk func(node *html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode {
			id, key := attribute(node, "data-confid"), attribute(node, "data-key")
			if id != "" && key != "" {
				confirmation := Confirmation{ID: id, Key: key}
				collectDescriptions(node, &confirmation)
				confirmations = append(confirmations, confirmation)
				return
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(document)
	return confirmations, nil
}

// collectDescriptions fills the icon and description fields of an entry.
func collectDescriptions(root *html.Node, confirmation *Confirmation) {
	var descriptions []string
	var contentText string

	var walk func(node *html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode {
			switch node.Data {
			case "img":
				if confirmation.IconURL == "" {
					confirmation.IconURL = attribute(node, "src")
				}
			case "div":
				class := attribute(node, "class")
				if strings.Contains(class, "mobileconf_list_entry_description") {
					if text := strings.TrimSpace(textContent(node)); text != "" {
						descriptions = append(descriptions, text)
					}
				}
				if strings.Contains(class, "mobileconf_list_entry_content") && contentText == "" {
					contentText = strings.TrimSpace(textContent(node))
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(root)

	// Some layouts omit the description class; fall back to the content
	// block as the single description.
	texts := descriptions
	if len(texts) == 0 && contentText != "" {
		texts = []string{contentText}
	}
	if len(texts) > 0 {
		confirmation.Title = texts[0]
	}
	if len(texts) > 1 {
		confirmation.Secondary = texts[1]
	}
	if len(texts) > 2 {
		confirmation.Time = texts[2]
	}
}

// attribute returns an element attribute value.
func attribute(node *html.Node, name string) string {
	for _, attr := range node.Attr {
		if attr.Key == name {
			return attr.Val
		}
	}
	return ""
}

// textContent concatenates the text below a node.
func textContent(node *html.Node) string {
	var builder strings.Builder
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.TextNode {
			builder.WriteString(n.Data)
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(node)
	return builder.String()
}

// AcceptConfirmation accepts one confirmation (op=allow).
func (c *Client) AcceptConfirmation(ctx context.Context, confirmation Confirmation) error {
	return c.confirmationOperation(ctx, "allow", confirmation)
}

// DenyConfirmation cancels one confirmation (op=cancel).
func (c *Client) DenyConfirmation(ctx context.Context, confirmation Confirmation) error {
	return c.confirmationOperation(ctx, "cancel", confirmation)
}

// confirmationOperation performs the ajaxop request.
func (c *Client) confirmationOperation(ctx context.Context, op string, confirmation Confirmation) error {
	params, _, err := c.confirmationParams()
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
		return fmt.Errorf("steam: %s confirmation failed: %s", op, payload.Message)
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
