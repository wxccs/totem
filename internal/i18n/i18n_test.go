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

func TestAllTwelveLocalesAreEmbedded(t *testing.T) {
	want := []string{
		"ar", "bn", "de", "en", "es", "fr", "hi", "id", "pt", "ru", "ur", "zh-CN",
	}
	available := Available()
	if len(available) != len(want) {
		t.Fatalf("Available() = %v, want %v", available, want)
	}
	for index, name := range want {
		if available[index] != name {
			t.Errorf("Available()[%d] = %q, want %q", index, available[index], name)
		}
	}
}

func TestEveryLocaleTranslatesEveryKey(t *testing.T) {
	baseline := catalogs["en"]
	for _, language := range Available() {
		catalog := catalogs[language]
		for key := range baseline {
			if _, ok := catalog[key]; !ok {
				t.Errorf("locale %s is missing key %q", language, key)
			}
		}
	}
}

func TestRTLLanguagesHaveDirectionSupport(t *testing.T) {
	// The UI delegates direction to the desktop locale; here we only pin
	// that the RTL catalogs load and translate.
	for _, language := range []string{"ar", "ur"} {
		SetLanguage(language)
		if got := T("app.empty.add"); got == "" || got == "app.empty.add" {
			t.Errorf("locale %s did not translate app.empty.add", language)
		}
	}
	SetLanguage("en")
}

func TestNativeName(t *testing.T) {
	if got := NativeName("zh-CN"); got != "简体中文" {
		t.Errorf("NativeName(zh-CN) = %q", got)
	}
	if got := NativeName("de"); got != "Deutsch" {
		t.Errorf("NativeName(de) = %q", got)
	}
	if got := NativeName("xx"); got != "xx" {
		t.Errorf("NativeName(xx) = %q", got)
	}
}

func TestResolvePreferred(t *testing.T) {
	cases := []struct {
		tags []string
		want string
	}{
		{[]string{"de-DE", "en-US"}, "de"},
		{[]string{"zh-Hans-CN"}, "zh-CN"},
		{[]string{"zh_CN.UTF-8"}, "zh-CN"},
		{[]string{"xx-YY", "fr-FR"}, "fr"},
		{[]string{"pt-BR"}, "pt"},
		{nil, "en"},
	}
	for _, tc := range cases {
		if got := ResolvePreferred(tc.tags); got != tc.want {
			t.Errorf("ResolvePreferred(%v) = %q, want %q", tc.tags, got, tc.want)
		}
	}
}
