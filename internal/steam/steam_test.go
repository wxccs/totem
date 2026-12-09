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

// stubServer emulates the Steam mobile login, IMobileAuth, and
// confirmation endpoints.
type stubServer struct {
	server   *httptest.Server
	private  *rsa.PrivateKey
	mu       sync.Mutex
	requests []recordedRequest
}

type recordedRequest struct {
	path  string
	query string
	form  map[string]string
}

func newStubServer(t *testing.T) *stubServer {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating RSA key: %v", err)
	}
	stub := &stubServer{private: key}
	mux := http.NewServeMux()

	mux.HandleFunc("/mobilelogin/getrsakey", func(w http.ResponseWriter, r *http.Request) {
		stub.record(r)
		_ = r.ParseForm()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success":       true,
			"publickey_mod": hex.EncodeToString(key.N.Bytes()),
			"publickey_exp": fmt.Sprintf("%x", key.E),
			"timestamp":     "1700000000000",
		})
	})

	mux.HandleFunc("/mobilelogin/dologin/", func(w http.ResponseWriter, r *http.Request) {
		stub.record(r)
		_ = r.ParseForm()

		encrypted, err := base64.StdEncoding.DecodeString(r.Form.Get("password"))
		if err != nil {
			http.Error(w, "bad base64", http.StatusBadRequest)
			return
		}
		//nolint:staticcheck // Mirrors the Steam protocol under test.
		plaintext, err := rsa.DecryptPKCS1v15(nil, key, encrypted)
		if err != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": false, "message": "invalid password",
			})
			return
		}

		response := map[string]any{"success": false}
		switch {
		case string(plaintext) != "fixture-password":
			response["message"] = "The account name or password that you have entered is incorrect."
		case r.Form.Get("twofactorcode") != "PV9M4":
			response["requires_twofactor"] = true
			response["message"] = "two-factor code required"
		default:
			oauth, _ := json.Marshal(map[string]string{
				"oauth_token": "fixture-oauth-token",
				"steamid":     "76561190000000000",
			})
			response["success"] = true
			response["oauth"] = string(oauth)
		}
		_ = json.NewEncoder(w).Encode(response)
	})

	mux.HandleFunc("/IMobileAuthService/GetWGToken/v0001", func(w http.ResponseWriter, r *http.Request) {
		stub.record(r)
		_ = r.ParseForm()
		if r.Form.Get("access_token") != "fixture-oauth-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"response": map[string]string{
				"token":        "fixture-token",
				"token_secure": "fixture-token-secure",
			},
		})
	})

	mux.HandleFunc("/ITwoFactorService/QueryTime/v0001", func(w http.ResponseWriter, r *http.Request) {
		stub.record(r)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"response": map[string]string{"server_time": "1700000600"},
		})
	})

	mux.HandleFunc("/mobileconf/conf", func(w http.ResponseWriter, r *http.Request) {
		stub.record(r)
		_, _ = w.Write([]byte(mobileConfHTML))
	})

	mux.HandleFunc("/mobileconf/ajaxop", func(w http.ResponseWriter, r *http.Request) {
		stub.record(r)
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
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
	s.requests = append(s.requests, recordedRequest{path: r.URL.Path, query: r.URL.RawQuery, form: form})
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

const mobileConfHTML = `<html><body><div class="mobileconf_list">
<div class="mobileconf_list_entry" data-confid="111" data-key="222" data-type="2">
<img src="https://cdn.example/item1.png">
<div class="mobileconf_list_entry_content">
<div class="mobileconf_list_entry_description">You are trading item one</div>
<div class="mobileconf_list_entry_description">to Buyer</div>
<div class="mobileconf_list_entry_description">2 hours ago</div>
</div>
</div>
<div class="mobileconf_list_entry" data-confid="333" data-key="444" data-type="3">
<div class="mobileconf_list_entry_content">
<div class="mobileconf_list_entry_description">You are receiving item two</div>
</div>
</div>
</div></body></html>`

func newTestClient(t *testing.T, stub *stubServer) *Client {
	t.Helper()
	client := New(Config{
		CommunityURL: stub.server.URL,
		APIURL:       stub.server.URL,
	})
	client.SetAccount(Account{
		SteamID:        "76561190000000000",
		AccessToken:    "fixture-oauth-token",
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
	if result.SteamID != "76561190000000000" || result.AccessToken != "fixture-oauth-token" {
		t.Errorf("login result = %+v", result)
	}

	dologin, ok := stub.find("/mobilelogin/dologin/")
	if !ok {
		t.Fatal("dologin request missing")
	}
	if dologin.form["donotache"] == "" {
		t.Error("donotache field missing")
	}
	if dologin.form["oauth_client_id"] != "DE45CD61" {
		t.Errorf("oauth_client_id = %q", dologin.form["oauth_client_id"])
	}
	if dologin.form["twofactorcode"] != "PV9M4" {
		t.Errorf("twofactorcode = %q", dologin.form["twofactorcode"])
	}
	if dologin.form["username"] != "fixture-user" {
		t.Errorf("username = %q", dologin.form["username"])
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
	if first.ID != "111" || first.Key != "222" {
		t.Errorf("first confirmation = %+v", first)
	}
	if first.IconURL != "https://cdn.example/item1.png" {
		t.Errorf("icon = %q", first.IconURL)
	}
	if first.Title != "You are trading item one" || first.Secondary != "to Buyer" || first.Time != "2 hours ago" {
		t.Errorf("descriptions = %q/%q/%q", first.Title, first.Secondary, first.Time)
	}

	request, ok := stub.find("/mobileconf/conf")
	if !ok {
		t.Fatal("conf list request missing")
	}
	if !strings.Contains(request.query, "tag=conf") || !strings.Contains(request.query, "m=android") {
		t.Errorf("list query = %q", request.query)
	}
	if !strings.Contains(request.query, "t=1700000000") {
		t.Errorf("list query lacks server time: %q", request.query)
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
	var ops []string
	for _, request := range stub.requests {
		if request.path != "/mobileconf/ajaxop" {
			continue
		}
		if request.query == "" {
			t.Error("ajaxop query missing")
		}
		for _, pair := range strings.Split(request.query, "&") {
			if strings.HasPrefix(pair, "op=") {
				ops = append(ops, strings.TrimPrefix(pair, "op="))
			}
		}
	}
	if len(ops) != 2 || ops[0] != "allow" || ops[1] != "cancel" {
		t.Errorf("ops = %v, want [allow cancel]", ops)
	}
}

func TestRefreshSession(t *testing.T) {
	stub := newStubServer(t)
	client := newTestClient(t, stub)

	if err := client.RefreshSession(context.Background()); err != nil {
		t.Fatalf("RefreshSession: %v", err)
	}
}

func TestParseOAuthString(t *testing.T) {
	steamID, token, err := parseOAuthString(`{"oauth_token":"tok","steamid":"123"}`)
	if err != nil || steamID != "123" || token != "tok" {
		t.Errorf("parseOAuthString = %q/%q/%v", steamID, token, err)
	}
	if _, _, err := parseOAuthString("not json"); err == nil {
		t.Error("invalid oauth string unexpectedly parsed")
	}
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
