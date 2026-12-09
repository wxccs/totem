package i18n

import (
	"strings"
	"testing"
)

func TestEnglishBaseline(t *testing.T) {
	SetLanguage("en")

	if got := T("app.empty.title"); got != "No authenticators yet" {
		t.Errorf("T(app.empty.title) = %q", got)
	}
}

func TestLanguageSwitch(t *testing.T) {
	SetLanguage("zh-CN")
	t.Cleanup(func() { SetLanguage("en") })

	if got := T("app.empty.title"); !strings.Contains(got, "认证器") {
		t.Errorf("zh-CN translation not applied: %q", got)
	}
}

func TestMissingKeyFallsBackToEnglish(t *testing.T) {
	SetLanguage("zh-CN")
	t.Cleanup(func() { SetLanguage("en") })

	if got := T("this.key.does.not.exist"); got != "this.key.does.not.exist" {
		t.Errorf("missing key should return the key itself, got %q", got)
	}
}

func TestUnknownLanguageFallsBackToEnglish(t *testing.T) {
	SetLanguage("xx-YY")
	t.Cleanup(func() { SetLanguage("en") })

	if got := Language(); got != "en" {
		t.Errorf("Language() = %q, want en", got)
	}
	if got := T("app.empty.add"); got != "Add authenticator" {
		t.Errorf("fallback translation = %q", got)
	}
}

func TestAvailableIncludesBaselineAndChinese(t *testing.T) {
	available := Available()
	foundEn, foundZh := false, false
	for _, lang := range available {
		switch lang {
		case "en":
			foundEn = true
		case "zh-CN":
			foundZh = true
		}
	}
	if !foundEn || !foundZh {
		t.Errorf("Available() = %v", available)
	}
}

func TestFormatSubstitutesArguments(t *testing.T) {
	SetLanguage("en")
	if got := Format("error.generic", map[string]string{"error": "boom"}); got != "Something went wrong: boom" {
		t.Errorf("Format = %q", got)
	}
}
