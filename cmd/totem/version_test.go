package main

import (
	"strings"
	"testing"
)

func TestVersionInfoString(t *testing.T) {
	info := VersionInfo{
		Name:      "totem",
		Version:   "1.2.3",
		GoVersion: "go1.27.4",
		BuildEnv:  "linux/amd64",
		Commit:    "abc1234",
		BuildTime: "2026-12-09T00:00:00Z",
	}

	out := info.String()

	for _, want := range []string{
		"totem 1.2.3",
		"Go version: go1.27.4",
		"Build environment: linux/amd64",
		"Git commit: abc1234",
		"Build time: 2026-12-09T00:00:00Z",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("version output %q does not contain %q", out, want)
		}
	}
}
