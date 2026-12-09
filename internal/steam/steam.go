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
	// oauthClientID is the mobile OAuth client ID used by the official app.
	oauthClientID = "DE45CD61"
	// oauthScope is the OAuth scope requested at login.
	oauthScope = "read_profile write_profile read_client write_client"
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
	IdentitySecret string
	DeviceID       string
	ServerTimeDiff int64
}

// LoginResult reports a successful login.
type LoginResult struct {
	SteamID     string
	AccessToken string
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

// Login performs the mobile login flow. codeFn returns the current Steam
// Guard code and may be called several times.
func (c *Client) Login(ctx context.Context, username, password string, codeFn func() (string, error)) (*LoginResult, error) {
	modulus, exponent, timestamp, err := c.fetchRSAKey(ctx, username)
	if err != nil {
		return nil, err
	}

	encryptedPassword, err := encryptPassword(password, modulus, exponent)
	if err != nil {
		return nil, err
	}

	code, err := codeFn()
	if err != nil {
		return nil, fmt.Errorf("steam: generating Steam Guard code: %w", err)
	}

	form := url.Values{}
	form.Set("password", encryptedPassword)
	form.Set("username", username)
	form.Set("twofactorcode", code)
	form.Set("emailauth", "")
	form.Set("captchagid", "")
	form.Set("captcha_text", "")
	form.Set("emailsteamid", "")
	form.Set("rsatimestamp", timestamp)
	form.Set("remember_login", "false")
	form.Set("oauth_client_id", oauthClientID)
	form.Set("oauth_scope", oauthScope)
	// The field name is misspelled in the Steam mobile protocol; it is
	// reproduced verbatim for compatibility.
	form.Set("donotache", strconv.FormatInt(c.now().UnixMilli(), 10))

	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.communityURL+"/mobilelogin/dologin/", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("steam: building login request: %w", err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("User-Agent", userAgent)
	request.Header.Set("X-Requested-With", "com.valvesoftware.android.steam.community")

	response, err := c.httpClient.Do(request)
	if err != nil {
		return nil, fmt.Errorf("steam: login request: %w", err)
	}
	defer func() { _ = response.Body.Close() }()

	var payload struct {
		Success           bool   `json:"success"`
		Message           string `json:"message"`
		RequiresTwoFactor bool   `json:"requires_twofactor"`
		CaptchaNeeded     bool   `json:"captcha_needed"`
		EmailAuthNeeded   bool   `json:"emailauth_needed"`
		OAuth             string `json:"oauth"`
	}
	if err := decodeJSONBody(response, &payload); err != nil {
		return nil, err
	}

	switch {
	case payload.CaptchaNeeded:
		return nil, ErrCaptchaRequired
	case payload.EmailAuthNeeded:
		return nil, ErrEmailAuthRequired
	case !payload.Success:
		if payload.RequiresTwoFactor {
			return nil, ErrTwoFactorRequired
		}
		if strings.Contains(strings.ToLower(payload.Message), "password") ||
			strings.Contains(strings.ToLower(payload.Message), "incorrect") {
			return nil, ErrInvalidCredentials
		}
		if strings.TrimSpace(payload.Message) == "" {
			return nil, ErrSteamRejected
		}
		return nil, fmt.Errorf("steam: login failed: %s", payload.Message)
	}

	steamID, accessToken, err := parseOAuthString(payload.OAuth)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	c.account.SteamID = steamID
	c.account.AccessToken = accessToken
	c.mu.Unlock()

	return &LoginResult{SteamID: steamID, AccessToken: accessToken}, nil
}

// parseOAuthString decodes the stringified JSON in the oauth field.
func parseOAuthString(raw string) (steamID, accessToken string, err error) {
	var payload struct {
		SteamID    string `json:"steamid"`
		OAuthToken string `json:"oauth_token"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return "", "", fmt.Errorf("steam: decoding oauth payload: %w", err)
	}
	if payload.SteamID == "" || payload.OAuthToken == "" {
		return "", "", errors.New("steam: oauth payload is incomplete")
	}
	return payload.SteamID, payload.OAuthToken, nil
}

// fetchRSAKey retrieves the login RSA public key.
func (c *Client) fetchRSAKey(ctx context.Context, username string) (modulus, exponent, timestamp string, err error) {
	form := url.Values{}
	form.Set("username", username)

	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.communityURL+"/mobilelogin/getrsakey", strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", "", fmt.Errorf("steam: building RSA key request: %w", err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("User-Agent", userAgent)

	response, err := c.httpClient.Do(request)
	if err != nil {
		return "", "", "", fmt.Errorf("steam: RSA key request: %w", err)
	}
	defer func() { _ = response.Body.Close() }()

	var payload struct {
		Success      bool   `json:"success"`
		PublicKeyMod string `json:"publickey_mod"`
		PublicKeyExp string `json:"publickey_exp"`
		Timestamp    string `json:"timestamp"`
	}
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		return "", "", "", fmt.Errorf("steam: decoding RSA key response: %w", err)
	}
	if !payload.Success || payload.PublicKeyMod == "" || payload.PublicKeyExp == "" {
		return "", "", "", errors.New("steam: RSA key unavailable")
	}
	return payload.PublicKeyMod, payload.PublicKeyExp, payload.Timestamp, nil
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

// RefreshSession exchanges the access token for fresh session cookies.
func (c *Client) RefreshSession(ctx context.Context) error {
	c.mu.Lock()
	accessToken := c.account.AccessToken
	c.mu.Unlock()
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
