// Package i18n loads the embedded locale catalogs and resolves UI strings,
// falling back to English when a key or language is missing.
package i18n

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"sync"

	"github.com/wxccs/totem/locales"
)

const baselineLanguage = "en"

var (
	mu       sync.RWMutex
	current  = baselineLanguage
	catalogs map[string]map[string]string
)

func init() {
	catalogs = loadCatalogs()
}

// loadCatalogs reads every embedded locale JSON file.
func loadCatalogs() map[string]map[string]string {
	loaded := make(map[string]map[string]string)

	entries, err := fs.ReadDir(locales.FS, ".")
	if err != nil {
		return loaded
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		data, err := locales.FS.ReadFile(entry.Name())
		if err != nil {
			continue
		}
		var messages map[string]string
		if err := json.Unmarshal(data, &messages); err != nil {
			continue
		}
		loaded[strings.TrimSuffix(entry.Name(), ".json")] = messages
	}
	return loaded
}

// SetLanguage switches the active catalog. Unknown languages fall back to
// English.
func SetLanguage(language string) {
	mu.Lock()
	defer mu.Unlock()

	if _, ok := catalogs[language]; ok {
		current = language
		return
	}
	current = baselineLanguage
}

// Language reports the active catalog name.
func Language() string {
	mu.RLock()
	defer mu.RUnlock()
	return current
}

// Available lists the embedded catalog names.
func Available() []string {
	mu.RLock()
	defer mu.RUnlock()

	names := make([]string, 0, len(catalogs))
	for name := range catalogs {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// nativeNames lists each catalog's language name in that language.
var nativeNames = map[string]string{
	"ar":    "العربية",
	"bn":    "বাংলা",
	"de":    "Deutsch",
	"en":    "English",
	"es":    "Español",
	"fr":    "Français",
	"hi":    "हिन्दी",
	"id":    "Bahasa Indonesia",
	"pt":    "Português",
	"ru":    "Русский",
	"ur":    "اردو",
	"zh-CN": "简体中文",
}

// NativeName returns the name of a catalog's language in that language.
// Unknown names are returned unchanged.
func NativeName(language string) string {
	if name, ok := nativeNames[language]; ok {
		return name
	}
	return language
}

// ResolvePreferred returns the catalog that best matches the first
// preferred BCP 47 tag, matching by primary language, or English when none
// matches.
func ResolvePreferred(tags []string) string {
	for _, tag := range tags {
		if name := matchTag(tag); name != "" {
			return name
		}
	}
	return baselineLanguage
}

// matchTag maps a BCP 47 or POSIX locale to an embedded catalog by its
// primary language; the only Chinese catalog is Simplified Chinese.
func matchTag(tag string) string {
	tag = strings.ToLower(strings.TrimSpace(tag))
	if index := strings.IndexAny(tag, "-_.@"); index >= 0 {
		tag = tag[:index]
	}
	if tag == "" {
		return ""
	}
	for _, name := range Available() {
		if strings.EqualFold(name, tag) || (tag == "zh" && name == "zh-CN") {
			return name
		}
	}
	return ""
}

// T resolves a key in the active catalog, then in English, then returns the
// key itself.
func T(key string) string {
	mu.RLock()
	defer mu.RUnlock()

	if catalog, ok := catalogs[current]; ok {
		if value, ok := catalog[key]; ok {
			return value
		}
	}
	if catalog, ok := catalogs[baselineLanguage]; ok {
		if value, ok := catalog[key]; ok {
			return value
		}
	}
	return key
}

// Format resolves a key and substitutes {name} placeholders.
func Format(key string, values map[string]string) string {
	message := T(key)
	for name, value := range values {
		message = strings.ReplaceAll(message, "{"+name+"}", value)
	}
	return message
}

// Errorf formats the generic error message with the given error.
func Errorf(err error) string {
	return Format("error.generic", map[string]string{"error": fmt.Sprint(err)})
}
