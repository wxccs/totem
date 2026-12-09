package listrow

import (
	"testing"
	"time"

	"github.com/wxccs/totem/internal/i18n"
	"github.com/wxccs/totem/internal/secret"
	"github.com/wxccs/totem/internal/vault"
)

func testAuth(id, name, issuer string, typ secret.Type, order int) *vault.Authenticator {
	return &vault.Authenticator{
		ID: id, Name: name, Issuer: issuer, Type: typ, Order: order,
		Digits: 6, Period: 30, Algorithm: "SHA1",
		Secret: []byte("12345678901234567890"),
	}
}

func testItems() []*vault.Authenticator {
	return []*vault.Authenticator{
		testAuth("t1", "Google Account", "Google", secret.TypeTOTP, 0),
		testAuth("t2", "Second TOTP", "Example", secret.TypeTOTP, 1),
		testAuth("h1", "HOTP Account", "", secret.TypeHOTP, 2),
		testAuth("s1", "Steam Account", "Steam", secret.TypeSteam, 3),
		testAuth("b1", "Battle.net Account", "Battle.net", secret.TypeBattleNet, 4),
		testAuth("r1", "Trion Account", "Trion", secret.TypeTrion, 5),
	}
}

func TestShowCodeHidesAfterTenSeconds(t *testing.T) {
	model := New(testItems(), ViewFlat, nil)
	auth := model.Items()[0]
	start := time.Unix(1000, 0)

	model.ShowCode(auth, start)
	if !model.CodeVisible(auth, start) {
		t.Fatal("code not visible immediately after showing")
	}
	if !model.CodeVisible(auth, start.Add(9*time.Second)) {
		t.Error("code hid before ten seconds")
	}
	if model.CodeVisible(auth, start.Add(10*time.Second)) {
		t.Error("code still visible after ten seconds")
	}

	model.Expire(start.Add(11 * time.Second))
	if _, ok := model.shownUntil[auth.ID]; ok {
		t.Error("expired show window was not cleaned up")
	}
}

func TestAutoRefreshStaysVisible(t *testing.T) {
	items := testItems()
	items[0].AutoRefresh = true
	model := New(items, ViewFlat, nil)
	auth := model.Items()[0]
	now := time.Unix(2000, 0)

	if !model.CodeVisible(auth, now) {
		t.Error("auto-refresh authenticator is not visible")
	}
	if !model.CodeVisible(auth, now.Add(24*time.Hour)) {
		t.Error("auto-refresh authenticator hid over time")
	}
}

func TestLockedAuthenticatorRequiresUnlockWindow(t *testing.T) {
	items := testItems()
	items[0].Locked = true
	model := New(items, ViewFlat, nil)
	auth := model.Items()[0]
	now := time.Unix(3000, 0)

	if model.CodeVisible(auth, now) {
		t.Error("locked authenticator shows a code without unlocking")
	}

	model.MarkUnlocked(auth, now)
	if !model.CodeVisible(auth, now.Add(9*time.Second)) {
		t.Error("unlocked authenticator is not visible inside the window")
	}
	if model.Unlocked(auth, now.Add(10*time.Second)) {
		t.Error("unlock window did not expire")
	}

	relocked := model.Expire(now.Add(10 * time.Second))
	if len(relocked) != 1 || relocked[0] != auth {
		t.Errorf("Expire returned %v, want the locked authenticator", relocked)
	}
	if model.CodeVisible(auth, now.Add(10*time.Second)) {
		t.Error("code visible after re-lock")
	}
}

func TestAutoRefreshLockedStaysHiddenUntilUnlock(t *testing.T) {
	items := testItems()
	items[0].AutoRefresh = true
	items[0].Locked = true
	model := New(items, ViewFlat, nil)
	auth := model.Items()[0]
	now := time.Unix(4000, 0)

	if model.CodeVisible(auth, now) {
		t.Error("locked auto-refresh authenticator exposed a code")
	}
	model.MarkUnlocked(auth, now)
	if !model.CodeVisible(auth, now.Add(time.Second)) {
		t.Error("unlocked auto-refresh authenticator is not visible")
	}
}

func TestHOTPCounterAdvancesOnlyWhenShown(t *testing.T) {
	model := New(testItems(), ViewFlat, nil)
	var hotp *vault.Authenticator
	for _, auth := range model.Items() {
		if auth.Type == secret.TypeHOTP {
			hotp = auth
		}
	}
	if hotp == nil {
		t.Fatal("HOTP fixture missing")
	}
	hotp.Counter = 5
	now := time.Unix(5000, 0)

	model.CodeVisible(hotp, now)
	model.Expire(now.Add(time.Hour))
	if hotp.Counter != 5 {
		t.Errorf("counter advanced without showing: %d", hotp.Counter)
	}

	model.ShowCode(hotp, now)
	if hotp.Counter != 6 {
		t.Errorf("counter after showing = %d, want 6", hotp.Counter)
	}
	model.ShowCode(hotp, now.Add(time.Second))
	if hotp.Counter != 7 {
		t.Errorf("counter after second show = %d, want 7", hotp.Counter)
	}
}

func TestSearchMatchesNameIssuerAndType(t *testing.T) {
	i18n.SetLanguage("en")
	t.Cleanup(func() { i18n.SetLanguage("en") })

	model := New(testItems(), ViewFlat, nil)

	model.SetQuery("google")
	if got := len(model.Visible()); got != 1 {
		t.Errorf("issuer search matched %d entries, want 1", got)
	}

	model.SetQuery("STEAM")
	if got := len(model.Visible()); got != 1 {
		t.Errorf("steam search matched %d entries, want 1", got)
	}
	if model.Visible()[0].ID != "s1" {
		t.Errorf("steam search matched %q", model.Visible()[0].ID)
	}

	model.SetQuery("totp")
	matched := model.Visible()
	if len(matched) != 2 || matched[0].Type != secret.TypeTOTP || matched[1].Type != secret.TypeTOTP {
		t.Errorf("TOTP type label search matched %v", matched)
	}

	model.SetQuery("  ")
	if model.SearchActive() {
		t.Error("whitespace query should not be active")
	}
	if got := len(model.Visible()); got != 6 {
		t.Errorf("cleared search shows %d entries, want 6", got)
	}
}

func TestSearchIgnoresGroupingAndCollapse(t *testing.T) {
	model := New(testItems(), ViewGrouped, map[secret.Type]bool{secret.TypeTOTP: true})
	model.SetQuery("Google Account")

	if len(model.Groups()) != 5 {
		t.Fatalf("unexpected group count before search: %d", len(model.Groups()))
	}
	visible := model.Visible()
	if len(visible) != 1 || visible[0].ID != "t1" {
		t.Errorf("searching inside a collapsed group returned %v", visible)
	}
}

func TestGroupedOrderingAndCollapseState(t *testing.T) {
	model := New(testItems(), ViewGrouped, nil)

	groups := model.Groups()
	wantTypes := []secret.Type{
		secret.TypeTOTP, secret.TypeHOTP, secret.TypeSteam,
		secret.TypeBattleNet, secret.TypeTrion,
	}
	if len(groups) != len(wantTypes) {
		t.Fatalf("group count = %d, want %d", len(groups), len(wantTypes))
	}
	for i, want := range wantTypes {
		if groups[i].Type != want {
			t.Errorf("group %d type = %q, want %q", i, groups[i].Type, want)
		}
	}
	if len(groups[0].Items) != 2 {
		t.Errorf("TOTP group has %d items", len(groups[0].Items))
	}

	model.ToggleCollapsed(secret.TypeTOTP)
	if !model.IsCollapsed(secret.TypeTOTP) {
		t.Error("TOTP group did not collapse")
	}
	model.ToggleCollapsed(secret.TypeTOTP)
	if model.IsCollapsed(secret.TypeTOTP) {
		t.Error("TOTP group did not expand")
	}
}

func TestSplitMatch(t *testing.T) {
	model := New(testItems(), ViewFlat, nil)
	model.SetQuery("count")

	before, match, after, ok := model.SplitMatch("Google Account")
	if !ok || before != "Google Ac" || match != "count" || after != "" {
		t.Errorf("SplitMatch = %q/%q/%q/%v", before, match, after, ok)
	}

	before, match, after, ok = model.SplitMatch("Other")
	if ok || before != "" || match != "" || after != "Other" {
		t.Errorf("non-match split = %q/%q/%q/%v", before, match, after, ok)
	}
}

func TestRemainingFraction(t *testing.T) {
	model := New(testItems(), ViewFlat, nil)
	auth := model.Items()[0]

	start := time.UnixMilli(1_000_000 / 30 * 30 * 1000)
	if got := model.Remaining(auth, start); got < 0.99 {
		t.Errorf("remaining at period start = %f, want ~1", got)
	}
	half := start.Add(15 * time.Second)
	if got := model.Remaining(auth, half); got < 0.45 || got > 0.55 {
		t.Errorf("remaining at half period = %f, want ~0.5", got)
	}
}
