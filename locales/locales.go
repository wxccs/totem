// Package locales embeds the UI translation catalogs.
package locales

import "embed"

// FS holds the locale JSON files at the repository root.
//
//go:embed *.json
var FS embed.FS
