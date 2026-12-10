package steam

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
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

// Synthetic enrollment values. They are fake and exist only to pin the
// protocol handling.
const (
	fixtureSharedSecret   = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	fixtureIdentitySecret = "AAECAwQFBgcICQoLDA0ODxAREhM="
	fixtureDeviceID       = "android:00112233-4455-6677-8899-aabbccddeeff"
)

type enrollStub struct {
	server  *httptest.Server
	private *rsa.PrivateKey
	mu      sync.Mutex
	forms   map[string][]map[string]string

	// Configurable responses; their zero values are set in newEnrollStub.
	addResponse    map[string]any
	phoneEmail     string
	phoneFormatted string
	awaitingEmail  bool
	secondsToWait  int
	// finalizeResponses is consumed one per finalize call; the last one
	// repeats.
	finalizeResponses []map[string]any
}

func newEnrollStub(t *testing.T) *enrollStub {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating RSA key: %v", err)
	}
	stub := &enrollStub{
		private:        key,
		forms:          map[string][]map[string]string{},
		addResponse:    authenticatorAddedResponse(),
		phoneEmail:     "fixture@example.com",
		phoneFormatted: "+1 555-0100",
	}
	mux := http.NewServeMux()

	mux.HandleFunc("/IAuthenticationService/GetPasswordRSAPublicKey/v1/", func(w http.ResponseWriter, r *http.Request) {
		stub.record(r)
		w.Header().Set("x-eresult", "1")
		_ = json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{
			"publickey_mod": hex.EncodeToString(key.N.Bytes()),
			"publickey_exp": fmt.Sprintf("%x", key.E),
			"timestamp":     "1700000000000",
		}})
	})
	mux.HandleFunc("/IAuthenticationService/BeginAuthSessionViaCredentials/v1/", func(w http.ResponseWriter, r *http.Request) {
		stub.record(r)
		// Steam's risk-control answers have null bodies.
		_, _ = w.Write([]byte("null"))
	})

	mux.HandleFunc("/ITwoFactorService/AddAuthenticator/v1/", func(w http.ResponseWriter, r *http.Request) {
		stub.record(r)
		stub.mu.Lock()
		response := stub.addResponse
		stub.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"response": response})
	})
	mux.HandleFunc("/ITwoFactorService/FinalizeAddAuthenticator/v1/", func(w http.ResponseWriter, r *http.Request) {
		stub.record(r)
		stub.mu.Lock()
		var response map[string]any
		if len(stub.finalizeResponses) > 0 {
			response = stub.finalizeResponses[0]
			if len(stub.finalizeResponses) > 1 {
				stub.finalizeResponses = stub.finalizeResponses[1:]
			}
		} else {
			response = map[string]any{"success": true, "want_more": false, "status": 1}
		}
		stub.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"response": response})
	})
	mux.HandleFunc("/ITwoFactorService/SendEmail/v1/", func(w http.ResponseWriter, r *http.Request) {
		stub.record(r)
		_ = json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{"eresult": 1}})
	})

	mux.HandleFunc("/IPhoneService/SetAccountPhoneNumber/v1/", func(w http.ResponseWriter, r *http.Request) {
		stub.record(r)
		stub.mu.Lock()
		email, formatted := stub.phoneEmail, stub.phoneFormatted
		stub.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{
			"confirmation_email_address": email,
			"phone_number_formatted":     formatted,
		}})
	})
	mux.HandleFunc("/IPhoneService/IsAccountWaitingForEmailConfirmation/v1/", func(w http.ResponseWriter, r *http.Request) {
		stub.record(r)
		stub.mu.Lock()
		awaiting, seconds := stub.awaitingEmail, stub.secondsToWait
		stub.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{
			"awaiting_email_confirmation": awaiting,
			"seconds_to_wait":             seconds,
		}})
	})
	mux.HandleFunc("/IPhoneService/SendPhoneVerificationCode/v1/", func(w http.ResponseWriter, r *http.Request) {
		stub.record(r)
		_ = json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{}})
	})
	mux.HandleFunc("/IPhoneService/VerifyAccountPhoneWithCode/v1/", func(w http.ResponseWriter, r *http.Request) {
		stub.record(r)
		_ = json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{}})
	})

	stub.server = httptest.NewServer(mux)
	t.Cleanup(stub.server.Close)
	return stub
}

// authenticatorAddedResponse is the successful AddAuthenticator reply.
func authenticatorAddedResponse() map[string]any {
	return map[string]any{
		"shared_secret":   fixtureSharedSecret,
		"identity_secret": fixtureIdentitySecret,
		"serial_number":   "5863833229240564824",
		"revocation_code": "R00000",
		"token_gid":       "0011223344556677",
		"uri":             "otpauth://totp/Steam:fixture?secret=" + fixtureSharedSecret,
		"server_time":     "1700000000",
		"secret_1":        "AAECAwQFBgcICQoLDA0ODw==",
		"status":          1,
		"next_step":       2,
	}
}

func (s *enrollStub) record(r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = r.ParseForm()
	form := map[string]string{}
	for key := range r.Form {
		form[key] = r.Form.Get(key)
	}
	s.forms[r.URL.Path] = append(s.forms[r.URL.Path], form)
}

func (s *enrollStub) lastForm(path string) map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries := s.forms[path]
	if len(entries) == 0 {
		return nil
	}
	return entries[len(entries)-1]
}

func (s *enrollStub) calls(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.forms[path])
}

func newEnrollClient(t *testing.T, stub *enrollStub) *Client {
	t.Helper()
	client := New(Config{CommunityURL: stub.server.URL, APIURL: stub.server.URL})
	client.SetAccount(Account{
		SteamID:     "76561190000000000",
		AccessToken: "fixture-oauth-token",
	})
	return client
}

func TestAddAuthenticator(t *testing.T) {
	stub := newEnrollStub(t)
	client := newEnrollClient(t, stub)
	client.SetClock(func() time.Time { return time.Unix(1700000000, 0) })

	result, err := client.AddAuthenticator(context.Background(), fixtureDeviceID)
	if err != nil {
		t.Fatalf("AddAuthenticator: %v", err)
	}
	if result.SharedSecret != fixtureSharedSecret || result.IdentitySecret != fixtureIdentitySecret {
		t.Errorf("result secrets do not match the stub response")
	}
	if result.RevocationCode != "R00000" || result.SerialNumber != "5863833229240564824" {
		t.Errorf("result = %+v", result)
	}
	if result.NextStep != enrollmentStepEnterSMSCode {
		t.Errorf("next_step = %d, want %d (SMS code)", result.NextStep, enrollmentStepEnterSMSCode)
	}

	form := stub.lastForm("/ITwoFactorService/AddAuthenticator/v1/")
	if form["authenticator_type"] != "1" {
		t.Errorf("authenticator_type = %q", form["authenticator_type"])
	}
	if form["device_identifier"] != fixtureDeviceID {
		t.Errorf("device_identifier = %q", form["device_identifier"])
	}
	if form["sms_phone_id"] != "1" || form["version"] != "2" {
		t.Errorf("add fields = %+v", form)
	}
	if form["authenticator_time"] != "1700000000" {
		t.Errorf("authenticator_time = %q", form["authenticator_time"])
	}
	if form["access_token"] != "fixture-oauth-token" || form["steamid"] != "76561190000000000" {
		t.Errorf("auth fields = %+v", form)
	}

	// The client keeps the returned secrets for the finalize step.
	account := client.Account()
	if account.IdentitySecret != fixtureIdentitySecret {
		t.Errorf("account identity secret not stored")
	}
}

func TestAddAuthenticatorStatuses(t *testing.T) {
	for status, want := range map[int]error{
		2:  ErrPhoneRequired,
		29: ErrAuthenticatorPresent,
	} {
		stub := newEnrollStub(t)
		stub.addResponse = map[string]any{"status": status}
		client := newEnrollClient(t, stub)

		if _, err := client.AddAuthenticator(context.Background(), fixtureDeviceID); !errors.Is(err, want) {
			t.Errorf("status %d error = %v, want %v", status, err, want)
		}
	}
}

func TestFinalizeEnrollmentRetriesWithTimeDrift(t *testing.T) {
	stub := newEnrollStub(t)
	stub.finalizeResponses = []map[string]any{
		{"success": true, "want_more": true, "status": 88},
		{"success": true, "want_more": true, "status": 1},
		{"success": true, "want_more": false, "status": 1},
	}
	client := newEnrollClient(t, stub)
	client.SetClock(func() time.Time { return time.Unix(1700000000, 0) })
	if _, err := client.AddAuthenticator(context.Background(), fixtureDeviceID); err != nil {
		t.Fatalf("AddAuthenticator: %v", err)
	}

	var times []int64
	if err := client.FinalizeEnrollment(context.Background(), "12345",
		func(unixSeconds int64) (string, error) {
			times = append(times, unixSeconds)
			return "ABCDE", nil
		}, 10); err != nil {
		t.Fatalf("FinalizeEnrollment: %v", err)
	}

	if calls := stub.calls("/ITwoFactorService/FinalizeAddAuthenticator/v1/"); calls != 3 {
		t.Fatalf("finalize calls = %d, want 3", calls)
	}
	wantTimes := []int64{1700000000, 1700000030, 1700000060}
	if len(times) != len(wantTimes) {
		t.Fatalf("code callback times = %v", times)
	}
	for index, want := range wantTimes {
		if times[index] != want {
			t.Errorf("attempt %d code time = %d, want %d", index, times[index], want)
		}
	}

	stub.mu.Lock()
	entries := append([]map[string]string(nil), stub.forms["/ITwoFactorService/FinalizeAddAuthenticator/v1/"]...)
	stub.mu.Unlock()
	for index, want := range wantTimes {
		if entries[index]["authenticator_time"] != fmt.Sprint(want) {
			t.Errorf("attempt %d authenticator_time = %q, want %d",
				index, entries[index]["authenticator_time"], want)
		}
		if entries[index]["activation_code"] != "12345" ||
			entries[index]["authenticator_code"] != "ABCDE" ||
			entries[index]["validate_sms_code"] != "1" {
			t.Errorf("attempt %d fields = %+v", index, entries[index])
		}
		if entries[index]["access_token"] != "fixture-oauth-token" {
			t.Errorf("attempt %d access_token = %q", index, entries[index]["access_token"])
		}
	}
}

func TestFinalizeEnrollmentActivationRejected(t *testing.T) {
	stub := newEnrollStub(t)
	stub.finalizeResponses = []map[string]any{
		{"success": false, "want_more": false, "status": 89},
	}
	client := newEnrollClient(t, stub)

	err := client.FinalizeEnrollment(context.Background(), "00000",
		func(int64) (string, error) { return "ABCDE", nil }, 10)
	if !errors.Is(err, ErrActivationCodeRejected) {
		t.Errorf("error = %v, want ErrActivationCodeRejected", err)
	}
	if calls := stub.calls("/ITwoFactorService/FinalizeAddAuthenticator/v1/"); calls != 1 {
		t.Errorf("finalize calls = %d, want 1", calls)
	}
}

func TestFinalizeEnrollmentExhaustsRetries(t *testing.T) {
	stub := newEnrollStub(t)
	stub.finalizeResponses = []map[string]any{
		{"success": true, "want_more": true, "status": 1},
	}
	client := newEnrollClient(t, stub)

	err := client.FinalizeEnrollment(context.Background(), "12345",
		func(int64) (string, error) { return "ABCDE", nil }, 3)
	if !errors.Is(err, ErrEnrollmentIncomplete) {
		t.Errorf("error = %v, want ErrEnrollmentIncomplete", err)
	}
	if calls := stub.calls("/ITwoFactorService/FinalizeAddAuthenticator/v1/"); calls != 3 {
		t.Errorf("finalize calls = %d, want 3", calls)
	}
}

func TestSendEnrollmentEmail(t *testing.T) {
	stub := newEnrollStub(t)
	client := newEnrollClient(t, stub)

	if err := client.SendEnrollmentEmail(context.Background()); err != nil {
		t.Fatalf("SendEnrollmentEmail: %v", err)
	}
	form := stub.lastForm("/ITwoFactorService/SendEmail/v1/")
	if form["email_type"] != "2" || form["steamid"] != "76561190000000000" {
		t.Errorf("email fields = %+v", form)
	}
	if form["access_token"] != "fixture-oauth-token" {
		t.Errorf("access_token = %q", form["access_token"])
	}
}

func TestSetPhoneNumber(t *testing.T) {
	stub := newEnrollStub(t)
	client := newEnrollClient(t, stub)

	result, err := client.SetPhoneNumber(context.Background(), "5550100", "US")
	if err != nil {
		t.Fatalf("SetPhoneNumber: %v", err)
	}
	if result.ConfirmationEmailAddress != "fixture@example.com" ||
		result.PhoneNumberFormatted != "+1 555-0100" {
		t.Errorf("result = %+v", result)
	}
	form := stub.lastForm("/IPhoneService/SetAccountPhoneNumber/v1/")
	if form["phone_number"] != "5550100" || form["phone_country_code"] != "US" {
		t.Errorf("phone fields = %+v", form)
	}

	if _, err := client.SetPhoneNumber(context.Background(), "", "US"); err == nil {
		t.Error("empty phone number unexpectedly accepted")
	}
}

func TestWaitingForPhoneEmail(t *testing.T) {
	stub := newEnrollStub(t)
	stub.awaitingEmail = true
	stub.secondsToWait = 30
	client := newEnrollClient(t, stub)

	awaiting, seconds, err := client.WaitingForPhoneEmail(context.Background())
	if err != nil {
		t.Fatalf("WaitingForPhoneEmail: %v", err)
	}
	if !awaiting || seconds != 30 {
		t.Errorf("awaiting/seconds = %t/%d", awaiting, seconds)
	}
}

func TestSendAndVerifyPhoneCode(t *testing.T) {
	stub := newEnrollStub(t)
	client := newEnrollClient(t, stub)

	if err := client.SendPhoneVerificationCode(context.Background()); err != nil {
		t.Fatalf("SendPhoneVerificationCode: %v", err)
	}
	if calls := stub.calls("/IPhoneService/SendPhoneVerificationCode/v1/"); calls != 1 {
		t.Errorf("send calls = %d", calls)
	}

	if err := client.VerifyPhoneWithCode(context.Background(), "123456"); err != nil {
		t.Fatalf("VerifyPhoneWithCode: %v", err)
	}
	form := stub.lastForm("/IPhoneService/VerifyAccountPhoneWithCode/v1/")
	if form["code"] != "123456" {
		t.Errorf("code = %q", form["code"])
	}
}

func TestLoginOpaqueRejection(t *testing.T) {
	stub := newEnrollStub(t)
	client := newEnrollClient(t, stub)

	_, err := client.Login(context.Background(), "fixture-user", "fixture-password",
		func() (string, error) { return "ABCDE", nil })
	if !errors.Is(err, ErrSteamRejected) {
		t.Errorf("error = %v, want ErrSteamRejected", err)
	}
}

func TestEnrollmentRequiresLogin(t *testing.T) {
	client := New(Config{})
	if _, err := client.AddAuthenticator(context.Background(), fixtureDeviceID); !errors.Is(err, ErrNotLoggedIn) {
		t.Errorf("AddAuthenticator error = %v, want ErrNotLoggedIn", err)
	}
	if err := client.FinalizeEnrollment(context.Background(), "1",
		func(int64) (string, error) { return "ABCDE", nil }, 1); !errors.Is(err, ErrNotLoggedIn) {
		t.Errorf("FinalizeEnrollment error = %v, want ErrNotLoggedIn", err)
	}
	if err := client.SendEnrollmentEmail(context.Background()); !errors.Is(err, ErrNotLoggedIn) {
		t.Errorf("SendEnrollmentEmail error = %v, want ErrNotLoggedIn", err)
	}
	if _, err := client.SetPhoneNumber(context.Background(), "5550100", "US"); !errors.Is(err, ErrNotLoggedIn) {
		t.Errorf("SetPhoneNumber error = %v, want ErrNotLoggedIn", err)
	}
	if _, _, err := client.WaitingForPhoneEmail(context.Background()); !errors.Is(err, ErrNotLoggedIn) {
		t.Errorf("WaitingForPhoneEmail error = %v, want ErrNotLoggedIn", err)
	}
	if err := client.SendPhoneVerificationCode(context.Background()); !errors.Is(err, ErrNotLoggedIn) {
		t.Errorf("SendPhoneVerificationCode error = %v, want ErrNotLoggedIn", err)
	}
	if err := client.VerifyPhoneWithCode(context.Background(), "123456"); !errors.Is(err, ErrNotLoggedIn) {
		t.Errorf("VerifyPhoneWithCode error = %v, want ErrNotLoggedIn", err)
	}
}

func TestDecodeBase64Secret(t *testing.T) {
	decoded, err := DecodeBase64Secret(fixtureIdentitySecret)
	if err != nil || len(decoded) != 20 {
		t.Errorf("DecodeBase64Secret = %d bytes, %v", len(decoded), err)
	}
	if _, err := DecodeBase64Secret("!!!"); err == nil {
		t.Error("invalid base64 unexpectedly decoded")
	}
	if !strings.Contains(strings.ToLower(fixtureSharedSecret), "a") {
		t.Log("fixture secret sanity")
	}
}

func TestFinalizeEnrollmentEmailCodeSkipsSMSValidation(t *testing.T) {
	stub := newEnrollStub(t)
	stub.addResponse = authenticatorAddedResponse()
	stub.addResponse["next_step"] = enrollmentStepEnterEmailCode
	stub.finalizeResponses = []map[string]any{
		{"success": true, "want_more": false, "status": 1},
	}
	client := newEnrollClient(t, stub)
	if _, err := client.AddAuthenticator(context.Background(), fixtureDeviceID); err != nil {
		t.Fatalf("AddAuthenticator: %v", err)
	}

	if err := client.FinalizeEnrollment(context.Background(), "EMAILCODE",
		func(int64) (string, error) { return "ABCDE", nil }, 3); err != nil {
		t.Fatalf("FinalizeEnrollment: %v", err)
	}
	form := stub.lastForm("/ITwoFactorService/FinalizeAddAuthenticator/v1/")
	if form["validate_sms_code"] != "0" {
		t.Errorf("validate_sms_code = %q, want 0 for an email code", form["validate_sms_code"])
	}
	if form["activation_code"] != "EMAILCODE" {
		t.Errorf("activation_code = %q", form["activation_code"])
	}
}
