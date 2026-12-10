package steam

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// identitySecret is a synthetic throwaway base64 secret used only by tests.
const identitySecret = "AAECAwQFBgcICQoLDA0ODxAREhM="

// Golden timehash vectors computed with an independent Python HMAC-SHA1
// implementation against the same identity secret.
const (
	goldenTimeHash1700000000 = "MnyTnNQlGkbWQN0NCU9mCTxb/Ec="
	goldenTimeHash1767225600 = "BIqRFKleiBgCqdsY/YGc6EmMye0="
)

func TestTimeHashGolden(t *testing.T) {
	hash, err := TimeHash(identitySecret, 1700000000, "conf")
	if err != nil {
		t.Fatalf("TimeHash: %v", err)
	}
	if hash != goldenTimeHash1700000000 {
		t.Errorf("TimeHash(1700000000) = %q, want %q", hash, goldenTimeHash1700000000)
	}

	hash, err = TimeHash(identitySecret, 1767225600, "conf")
	if err != nil {
		t.Fatalf("TimeHash: %v", err)
	}
	if hash != goldenTimeHash1767225600 {
		t.Errorf("TimeHash(1767225600) = %q, want %q", hash, goldenTimeHash1767225600)
	}

	if _, err := TimeHash("", 1, "conf"); err == nil {
		t.Error("empty identity secret unexpectedly accepted")
	}
}

// fixtureAccessToken is a JWT-shaped access token expiring in 2030.
const fixtureAccessToken = "eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjE5MDAwMDAwMDAsImlhdCI6MTg5OTk5MDAwMH0.fixture-signature"

// stubServer emulates the Steam authentication and confirmation
// endpoints.
type stubServer struct {
	server   *httptest.Server
	private  *rsa.PrivateKey
	mu       sync.Mutex
	requests []recordedRequest
	guardOK  bool
}

type recordedRequest struct {
	path   string
	query  string
	form   map[string]string
	cookie string
}

func newStubServer(t *testing.T) *stubServer {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating RSA key: %v", err)
	}
	stub := &stubServer{private: key}
	mux := http.NewServeMux()

	mux.HandleFunc("/IAuthenticationService/GetPasswordRSAPublicKey/v1/", func(w http.ResponseWriter, r *http.Request) {
		stub.record(r)
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Query().Get("account_name") != "fixture-user" {
			w.Header().Set("x-eresult", "5")
			_ = json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{}})
			return
		}
		w.Header().Set("x-eresult", "1")
		_ = json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{
			"publickey_mod": hex.EncodeToString(key.N.Bytes()),
			"publickey_exp": fmt.Sprintf("%x", key.E),
			"timestamp":     "1700000000000",
		}})
	})

	mux.HandleFunc("/IAuthenticationService/BeginAuthSessionViaCredentials/v1/", func(w http.ResponseWriter, r *http.Request) {
		stub.record(r)

		encrypted, err := base64.StdEncoding.DecodeString(inputString(r, "encrypted_password"))
		if err != nil {
			http.Error(w, "bad base64", http.StatusBadRequest)
			return
		}
		//nolint:staticcheck // Mirrors the Steam protocol under test.
		plaintext, err := rsa.DecryptPKCS1v15(nil, key, encrypted)
		if err != nil || string(plaintext) != "fixture-password" {
			w.Header().Set("x-eresult", "5")
			_ = json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{}})
			return
		}

		w.Header().Set("x-eresult", "1")
		_ = json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{
			"client_id":             "12345678901234567890",
			"request_id":            base64.StdEncoding.EncodeToString([]byte("fixture-request")),
			"interval":              1,
			"allowed_confirmations": []map[string]any{{"confirmation_type": 3}},
			"steamid":               "76561190000000000",
		}})
	})

	mux.HandleFunc("/IAuthenticationService/UpdateAuthSessionWithSteamGuardCode/v1/", func(w http.ResponseWriter, r *http.Request) {
		stub.record(r)
		if inputString(r, "code") != "PV9M4" || inputFloat(r, "code_type") != 3 {
			w.Header().Set("x-eresult", "65")
			_ = json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{}})
			return
		}
		stub.mu.Lock()
		stub.guardOK = true
		stub.mu.Unlock()
		w.Header().Set("x-eresult", "1")
		_ = json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{}})
	})

	mux.HandleFunc("/IAuthenticationService/PollAuthSessionStatus/v1/", func(w http.ResponseWriter, r *http.Request) {
		stub.record(r)
		stub.mu.Lock()
		guardOK := stub.guardOK
		stub.mu.Unlock()
		w.Header().Set("x-eresult", "1")
		if !guardOK {
			_ = json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{
			"access_token":  "fixture-oauth-token",
			"refresh_token": "fixture-refresh-token",
			"account_name":  "fixture-user",
		}})
	})

	mux.HandleFunc("/IAuthenticationService/GenerateAccessTokenForApp/v1/", func(w http.ResponseWriter, r *http.Request) {
		stub.record(r)
		if inputString(r, "refresh_token") != "fixture-refresh-token" {
			w.Header().Set("x-eresult", "15")
			_ = json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{}})
			return
		}
		w.Header().Set("x-eresult", "1")
		_ = json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{
			"access_token":  fixtureAccessToken,
			"refresh_token": "fixture-refresh-token",
		}})
	})

	mux.HandleFunc("/ITwoFactorService/QueryTime/v1/", func(w http.ResponseWriter, r *http.Request) {
		stub.record(r)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"response": map[string]string{"server_time": "1700000600"},
		})
	})

	mux.HandleFunc("/mobileconf/getlist", func(w http.ResponseWriter, r *http.Request) {
		stub.record(r)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true, "needauth": false, "message": "",
			"conf": []map[string]any{
				{
					"id": 111, "nonce": 222, "creator_id": 333, "type": "trade",
					"headline": "You are trading item one",
					"summary":  []string{"to Buyer", "2 hours ago"},
					"icon":     "https://cdn.example/item1.png",
				},
				{
					"id": 333, "nonce": 444, "creator_id": 555, "type": "trade",
					"headline": "You are receiving item two",
					"summary":  []string{"from Seller"},
				},
			},
		})
	})

	mux.HandleFunc("/mobileconf/ajaxop", func(w http.ResponseWriter, r *http.Request) {
		stub.record(r)
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
	})

	mux.HandleFunc("/mobileconf/details/111", func(w http.ResponseWriter, r *http.Request) {
		stub.record(r)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true, "html": "<div>fixture details</div>",
		})
	})

	stub.server = httptest.NewServer(mux)
	t.Cleanup(stub.server.Close)
	return stub
}

func (s *stubServer) record(r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = r.ParseForm()
	form := map[string]string{}
	for key := range r.Form {
		form[key] = r.Form.Get(key)
	}
	s.requests = append(s.requests, recordedRequest{
		path:   r.URL.Path,
		query:  r.URL.RawQuery,
		form:   form,
		cookie: r.Header.Get("Cookie"),
	})
}

func (s *stubServer) find(path string) (recordedRequest, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, request := range s.requests {
		if request.path == path {
			return request, true
		}
	}
	return recordedRequest{}, false
}

// inputJSON decodes the input_json form field of a request.
func inputJSON(r *http.Request) map[string]any {
	_ = r.ParseForm()
	var input map[string]any
	_ = json.Unmarshal([]byte(r.Form.Get("input_json")), &input)
	return input
}

// inputString returns a string field of a request's input_json.
func inputString(r *http.Request, key string) string {
	value, _ := inputJSON(r)[key].(string)
	return value
}

// inputFloat returns a numeric field of a request's input_json.
func inputFloat(r *http.Request, key string) float64 {
	value, _ := inputJSON(r)[key].(float64)
	return value
}

// recordedInput decodes the input_json of a recorded request.
func recordedInput(t *testing.T, request recordedRequest) map[string]any {
	t.Helper()
	var input map[string]any
	if err := json.Unmarshal([]byte(request.form["input_json"]), &input); err != nil {
		t.Fatalf("decoding recorded input_json: %v", err)
	}
	return input
}

func newTestClient(t *testing.T, stub *stubServer) *Client {
	t.Helper()
	client := New(Config{
		CommunityURL: stub.server.URL,
		APIURL:       stub.server.URL,
	})
	client.SetAccount(Account{
		SteamID:        "76561190000000000",
		AccessToken:    fixtureAccessToken,
		IdentitySecret: identitySecret,
		DeviceID:       "android:00112233-4455-6677-8899-aabbccddeeff",
		ServerTimeDiff: 0,
	})
	return client
}

func TestLoginSuccess(t *testing.T) {
	stub := newStubServer(t)
	client := newTestClient(t, stub)

	result, err := client.Login(context.Background(), "fixture-user", "fixture-password",
		func() (string, error) { return "PV9M4", nil })
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if result.SteamID != "76561190000000000" ||
		result.AccessToken != "fixture-oauth-token" ||
		result.RefreshToken != "fixture-refresh-token" {
		t.Errorf("login result = %+v", result)
	}

	keyRequest, ok := stub.find("/IAuthenticationService/GetPasswordRSAPublicKey/v1/")
	if !ok {
		t.Fatal("RSA key request missing")
	}
	if !strings.Contains(keyRequest.query, "account_name=fixture-user") {
		t.Errorf("RSA key query = %q", keyRequest.query)
	}

	beginRequest, ok := stub.find("/IAuthenticationService/BeginAuthSessionViaCredentials/v1/")
	if !ok {
		t.Fatal("begin auth session request missing")
	}
	begin := recordedInput(t, beginRequest)
	if begin["account_name"] != "fixture-user" {
		t.Errorf("account_name = %v", begin["account_name"])
	}
	if begin["device_friendly_name"] != "Totem" {
		t.Errorf("device_friendly_name = %v", begin["device_friendly_name"])
	}
	if begin["platform_type"] != float64(3) {
		t.Errorf("platform_type = %v, want 3 (mobile app)", begin["platform_type"])
	}
	if begin["website_id"] != "Mobile" {
		t.Errorf("website_id = %v", begin["website_id"])
	}
	if begin["remember_login"] != true {
		t.Errorf("remember_login = %v", begin["remember_login"])
	}
	if begin["encryption_timestamp"] != "1700000000000" {
		t.Errorf("encryption_timestamp = %v", begin["encryption_timestamp"])
	}
	if begin["encrypted_password"] == "" {
		t.Error("encrypted_password missing")
	}
	device, _ := begin["device_details"].(map[string]any)
	if device["device_friendly_name"] == "" {
		t.Errorf("device_details = %v", begin["device_details"])
	}

	updateRequest, ok := stub.find("/IAuthenticationService/UpdateAuthSessionWithSteamGuardCode/v1/")
	if !ok {
		t.Fatal("Steam Guard code request missing")
	}
	update := recordedInput(t, updateRequest)
	if update["code"] != "PV9M4" || update["code_type"] != float64(3) {
		t.Errorf("update input = %v", update)
	}
	if update["client_id"] != "12345678901234567890" {
		t.Errorf("client_id = %v", update["client_id"])
	}

	pollRequest, ok := stub.find("/IAuthenticationService/PollAuthSessionStatus/v1/")
	if !ok {
		t.Fatal("poll request missing")
	}
	poll := recordedInput(t, pollRequest)
	if poll["client_id"] != "12345678901234567890" {
		t.Errorf("poll client_id = %v", poll["client_id"])
	}
	if poll["request_id"] != base64.StdEncoding.EncodeToString([]byte("fixture-request")) {
		t.Errorf("poll request_id = %v", poll["request_id"])
	}
}

func TestLoginWrongPassword(t *testing.T) {
	stub := newStubServer(t)
	client := newTestClient(t, stub)

	_, err := client.Login(context.Background(), "fixture-user", "wrong-password",
		func() (string, error) { return "PV9M4", nil })
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("error = %v, want ErrInvalidCredentials", err)
	}
}

func TestLoginRequiresTwoFactor(t *testing.T) {
	stub := newStubServer(t)
	client := newTestClient(t, stub)

	_, err := client.Login(context.Background(), "fixture-user", "fixture-password",
		func() (string, error) { return "AAAAA", nil })
	if !errors.Is(err, ErrTwoFactorRequired) {
		t.Errorf("error = %v, want ErrTwoFactorRequired", err)
	}
}

func TestSyncTime(t *testing.T) {
	stub := newStubServer(t)
	client := newTestClient(t, stub)

	now := time.Unix(1700000000, 0)
	client.SetClock(func() time.Time { return now })

	if err := client.SyncTime(context.Background()); err != nil {
		t.Fatalf("SyncTime: %v", err)
	}
	diff := client.ServerTimeDiff()
	if diff < 599_000 || diff > 601_000 {
		t.Errorf("ServerTimeDiff = %d, want ~600000", diff)
	}

	// A failed sync keeps the previous offset.
	stub.server.Close()
	if err := client.SyncTime(context.Background()); err == nil {
		t.Error("sync against a closed server unexpectedly succeeded")
	}
	if client.ServerTimeDiff() != diff {
		t.Errorf("failed sync changed the offset to %d", client.ServerTimeDiff())
	}
}

func TestListConfirmations(t *testing.T) {
	stub := newStubServer(t)
	client := newTestClient(t, stub)
	client.SetClock(func() time.Time { return time.Unix(1700000000, 0) })

	confirmations, err := client.ListConfirmations(context.Background())
	if err != nil {
		t.Fatalf("ListConfirmations: %v", err)
	}
	if len(confirmations) != 2 {
		t.Fatalf("got %d confirmations, want 2", len(confirmations))
	}

	first := confirmations[0]
	if first.ID != "111" || first.Key != "222" || first.CreatorID != "333" {
		t.Errorf("first confirmation = %+v", first)
	}
	if first.Type != "trade" {
		t.Errorf("type = %q", first.Type)
	}
	if first.IconURL != "https://cdn.example/item1.png" {
		t.Errorf("icon = %q", first.IconURL)
	}
	if first.Title != "You are trading item one" || first.Secondary() != "to Buyer · 2 hours ago" {
		t.Errorf("title/secondary = %q/%q", first.Title, first.Secondary())
	}
	if len(first.Summary) != 2 {
		t.Errorf("summary = %v", first.Summary)
	}

	request, ok := stub.find("/mobileconf/getlist")
	if !ok {
		t.Fatal("confirmation list request missing")
	}
	query, err := url.ParseQuery(request.query)
	if err != nil {
		t.Fatalf("parsing list query: %v", err)
	}
	if query.Get("tag") != "conf" || query.Get("m") != "react" {
		t.Errorf("list query = %q", request.query)
	}
	if query.Get("t") != "1700000000" {
		t.Errorf("list query lacks server time: %q", request.query)
	}
	if query.Get("p") != "android:00112233-4455-6677-8899-aabbccddeeff" ||
		query.Get("a") != "76561190000000000" {
		t.Errorf("list query identity = %q", request.query)
	}
	expectedHash, err := TimeHash(identitySecret, 1700000000, "conf")
	if err != nil {
		t.Fatalf("TimeHash: %v", err)
	}
	if query.Get("k") != expectedHash {
		t.Errorf("list hash = %q, want %q", query.Get("k"), expectedHash)
	}
	if !strings.Contains(request.cookie, "steamLoginSecure=76561190000000000%7C%7C"+fixtureAccessToken) {
		t.Errorf("list cookie lacks the access token: %q", request.cookie)
	}
	if !strings.Contains(request.cookie, "sessionid=") || !strings.Contains(request.cookie, "mobileClient=android") {
		t.Errorf("list cookie lacks the mobile client: %q", request.cookie)
	}
}

func TestParseConfirmationsNeedsAuthentication(t *testing.T) {
	_, err := ParseConfirmations([]byte(`{"success":false,"needauth":true}`))
	if !errors.Is(err, ErrNotLoggedIn) {
		t.Errorf("error = %v, want ErrNotLoggedIn", err)
	}
}

func TestAcceptAndDeny(t *testing.T) {
	stub := newStubServer(t)
	client := newTestClient(t, stub)
	client.SetClock(func() time.Time { return time.Unix(1700000000, 0) })

	confirmation := Confirmation{ID: "111", Key: "222"}
	if err := client.AcceptConfirmation(context.Background(), confirmation); err != nil {
		t.Fatalf("AcceptConfirmation: %v", err)
	}
	if err := client.DenyConfirmation(context.Background(), confirmation); err != nil {
		t.Fatalf("DenyConfirmation: %v", err)
	}

	stub.mu.Lock()
	defer stub.mu.Unlock()
	var ops, tags, hashes []string
	for _, request := range stub.requests {
		if request.path != "/mobileconf/ajaxop" {
			continue
		}
		query, err := url.ParseQuery(request.query)
		if err != nil {
			t.Fatalf("parsing ajaxop query: %v", err)
		}
		ops = append(ops, query.Get("op"))
		tags = append(tags, query.Get("tag"))
		hashes = append(hashes, query.Get("k"))
		if query.Get("cid") != "111" || query.Get("ck") != "222" {
			t.Errorf("ajaxop confirmation = %q", request.query)
		}
		if !strings.Contains(request.cookie, "steamLoginSecure=") {
			t.Errorf("ajaxop cookie = %q", request.cookie)
		}
	}
	if len(ops) != 2 || ops[0] != "allow" || ops[1] != "cancel" {
		t.Errorf("ops = %v, want [allow cancel]", ops)
	}
	if len(tags) != 2 || tags[0] != "accept" || tags[1] != "reject" {
		t.Errorf("tags = %v, want [accept reject]", tags)
	}
	for index, tag := range tags {
		expected, err := TimeHash(identitySecret, 1700000000, tag)
		if err != nil {
			t.Fatalf("TimeHash: %v", err)
		}
		if hashes[index] != expected {
			t.Errorf("%s hash = %q, want %q", tag, hashes[index], expected)
		}
	}
}

func TestConfirmationDetails(t *testing.T) {
	stub := newStubServer(t)
	client := newTestClient(t, stub)
	client.SetClock(func() time.Time { return time.Unix(1700000000, 0) })

	html, err := client.ConfirmationDetails(context.Background(), Confirmation{ID: "111"})
	if err != nil {
		t.Fatalf("ConfirmationDetails: %v", err)
	}
	if html != "<div>fixture details</div>" {
		t.Errorf("details = %q", html)
	}

	request, ok := stub.find("/mobileconf/details/111")
	if !ok {
		t.Fatal("details request missing")
	}
	query, err := url.ParseQuery(request.query)
	if err != nil {
		t.Fatalf("parsing details query: %v", err)
	}
	if query.Get("tag") != "details" {
		t.Errorf("details tag = %q", query.Get("tag"))
	}
	expectedHash, err := TimeHash(identitySecret, 1700000000, "details")
	if err != nil {
		t.Fatalf("TimeHash: %v", err)
	}
	if query.Get("k") != expectedHash {
		t.Errorf("details hash = %q, want %q", query.Get("k"), expectedHash)
	}
	if !strings.Contains(request.cookie, "steamLoginSecure=") {
		t.Errorf("details cookie = %q", request.cookie)
	}
}

func TestRefreshSessionAcceptsValidAccessToken(t *testing.T) {
	stub := newStubServer(t)
	client := newTestClient(t, stub)
	client.SetClock(func() time.Time { return time.Unix(1700000000, 0) })

	if err := client.RefreshSession(context.Background()); err != nil {
		t.Fatalf("RefreshSession: %v", err)
	}
	stub.mu.Lock()
	defer stub.mu.Unlock()
	if len(stub.requests) != 0 {
		t.Errorf("valid access token triggered %d requests", len(stub.requests))
	}
}

func TestRefreshSessionRenewsExpiredAccessToken(t *testing.T) {
	stub := newStubServer(t)
	client := New(Config{CommunityURL: stub.server.URL, APIURL: stub.server.URL})
	client.SetClock(func() time.Time { return time.Unix(1700000000, 0) })
	client.SetAccount(Account{
		SteamID:        "76561190000000000",
		AccessToken:    testJWT(t, 1699999000),
		RefreshToken:   "fixture-refresh-token",
		IdentitySecret: identitySecret,
	})

	if err := client.RefreshSession(context.Background()); err != nil {
		t.Fatalf("RefreshSession: %v", err)
	}
	if got := client.Account().AccessToken; got != fixtureAccessToken {
		t.Errorf("renewed access token = %q, want fixture token", got)
	}
	if _, ok := stub.find("/IAuthenticationService/GenerateAccessTokenForApp/v1/"); !ok {
		t.Fatal("access token renewal request missing")
	}
}

// testJWT returns a JWT-shaped token with the given expiry.
func testJWT(t *testing.T, expiry int64) string {
	t.Helper()
	claims, err := json.Marshal(map[string]int64{"exp": expiry})
	if err != nil {
		t.Fatalf("marshalling claims: %v", err)
	}
	payload := base64.RawURLEncoding.EncodeToString(claims)
	return "eyJhbGciOiJIUzI1NiJ9." + payload + ".fixture-signature"
}

func TestPollerStormPrevention(t *testing.T) {
	var mu sync.Mutex
	failures := 0
	var errorNotifications int
	var newNotifications int

	poller := &Poller{
		List: func(context.Context) ([]Confirmation, error) {
			mu.Lock()
			defer mu.Unlock()
			if failures > 0 {
				failures--
				return nil, errors.New("boom")
			}
			return []Confirmation{{ID: "1", Key: "2"}}, nil
		},
		Accept: func(context.Context, Confirmation) error { return nil },
		Action: ActionNotify,
		OnError: func(error) {
			mu.Lock()
			errorNotifications++
			mu.Unlock()
		},
		OnNew: func(_ []Confirmation) {
			mu.Lock()
			newNotifications++
			mu.Unlock()
		},
		Throttle: func() {},
	}

	ctx := context.Background()

	// Five consecutive failures notify only once, at the third failure.
	failures = 5
	for range 5 {
		_ = poller.Step(ctx)
	}
	mu.Lock()
	if errorNotifications != 1 {
		t.Errorf("error notifications = %d, want 1", errorNotifications)
	}
	mu.Unlock()

	// A success resets the counter; three more failures notify again.
	if err := poller.Step(ctx); err != nil {
		t.Fatalf("recovering poll: %v", err)
	}
	failures = 3
	for range 3 {
		_ = poller.Step(ctx)
	}
	mu.Lock()
	if errorNotifications != 2 {
		t.Errorf("error notifications after reset = %d, want 2", errorNotifications)
	}
	mu.Unlock()

	// A successful poll reports new confirmations.
	newNotifications = 0
	poller.OnNew = func(_ []Confirmation) {
		mu.Lock()
		newNotifications++
		mu.Unlock()
	}
	if err := poller.Step(ctx); err != nil {
		t.Fatalf("Step: %v", err)
	}
	mu.Lock()
	if newNotifications != 1 {
		t.Errorf("new notifications = %d, want 1", newNotifications)
	}
	mu.Unlock()
}

func TestPollerAutoconfirm(t *testing.T) {
	var accepted []string

	poller := &Poller{
		List: func(context.Context) ([]Confirmation, error) {
			return []Confirmation{{ID: "1", Key: "a"}, {ID: "2", Key: "b"}}, nil
		},
		Accept: func(_ context.Context, confirmation Confirmation) error {
			accepted = append(accepted, confirmation.ID)
			return nil
		},
		Action:   ActionAutoConfirm,
		Throttle: func() {},
	}

	if err := poller.Step(context.Background()); err != nil {
		t.Fatalf("Step: %v", err)
	}
	if len(accepted) != 2 || accepted[0] != "2" || accepted[1] != "1" {
		t.Errorf("accepted = %v, want reverse order [2 1]", accepted)
	}
}

func TestRenewSessionForcesRenewal(t *testing.T) {
	stub := newStubServer(t)
	client := newTestClient(t, stub)
	client.SetAccount(Account{
		SteamID:        "76561190000000000",
		AccessToken:    fixtureAccessToken,
		RefreshToken:   "fixture-refresh-token",
		IdentitySecret: identitySecret,
		DeviceID:       "android:00112233-4455-6677-8899-aabbccddeeff",
	})

	if err := client.RenewSession(context.Background()); err != nil {
		t.Fatalf("RenewSession: %v", err)
	}
	if _, ok := stub.find("/IAuthenticationService/GenerateAccessTokenForApp/v1/"); !ok {
		t.Fatal("forced renewal did not call GenerateAccessTokenForApp")
	}

	client.SetAccount(Account{SteamID: "76561190000000000", AccessToken: fixtureAccessToken})
	if err := client.RenewSession(context.Background()); !errors.Is(err, ErrNotLoggedIn) {
		t.Errorf("renewal without a refresh token = %v, want ErrNotLoggedIn", err)
	}
}

func TestBeginLoginSessionSubmitCodeAndPoll(t *testing.T) {
	stub := newStubServer(t)
	client := newTestClient(t, stub)

	session, err := client.BeginLogin(context.Background(), "fixture-user", "fixture-password")
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	if session.SteamID() != "76561190000000000" {
		t.Errorf("steam id = %q", session.SteamID())
	}
	if got := session.RequiredCodeType(); got != guardTypeDeviceCode {
		t.Errorf("required code type = %d, want %d", got, guardTypeDeviceCode)
	}
	if got := session.Confirmations(); len(got) != 1 || got[0] != guardTypeDeviceCode {
		t.Errorf("confirmations = %v", got)
	}

	if err := session.SubmitCode(context.Background(), "PV9M4"); err != nil {
		t.Fatalf("SubmitCode: %v", err)
	}
	result, err := session.Poll(context.Background())
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if result.AccessToken != "fixture-oauth-token" || result.SteamID != "76561190000000000" {
		t.Errorf("result = %+v", result)
	}

	update, ok := stub.find("/IAuthenticationService/UpdateAuthSessionWithSteamGuardCode/v1/")
	if !ok {
		t.Fatal("Steam Guard code request missing")
	}
	input := recordedInput(t, update)
	if input["code"] != "PV9M4" || input["code_type"] != float64(guardTypeDeviceCode) {
		t.Errorf("update input = %v", input)
	}
}

func TestLoginSessionRejectsEmptyCode(t *testing.T) {
	stub := newStubServer(t)
	client := newTestClient(t, stub)

	session, err := client.BeginLogin(context.Background(), "fixture-user", "fixture-password")
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	if err := session.SubmitCode(context.Background(), "  "); !errors.Is(err, ErrTwoFactorRequired) {
		t.Errorf("empty code error = %v, want ErrTwoFactorRequired", err)
	}
}
