//go:build !darwin

package apppath

// originalExecutable returns executable unchanged on non-macOS platforms.
func originalExecutable(executable string) string {
	return executable
}
