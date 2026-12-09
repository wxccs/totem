// Package apppath resolves the location the running executable was
// launched from, undoing macOS App Translocation where possible.
package apppath

// OriginalExecutable returns executable's path before macOS App
// Translocation. On other platforms, and whenever the original location
// cannot be resolved, it returns executable unchanged.
func OriginalExecutable(executable string) string {
	return originalExecutable(executable)
}
