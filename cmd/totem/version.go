package main

import (
	"fmt"
	"runtime"
	"strings"
)

// Build metadata injected at link time via
// -ldflags "-X main.buildVersion=... -X main.buildCommit=..." and so on.
var (
	buildVersion = "dev"
	buildCommit  = "unknown"
	buildTime    = "unknown"
	buildEnv     = "unknown"
)

// VersionInfo carries the metadata printed by "totem --version".
type VersionInfo struct {
	Name      string
	Version   string
	GoVersion string
	BuildEnv  string
	Commit    string
	BuildTime string
}

// currentVersionInfo returns VersionInfo populated from link-time metadata.
func currentVersionInfo() VersionInfo {
	env := buildEnv
	if env == "" || env == "unknown" {
		env = runtime.GOOS + "/" + runtime.GOARCH
	}
	return VersionInfo{
		Name:      "totem",
		Version:   buildVersion,
		GoVersion: runtime.Version(),
		BuildEnv:  env,
		Commit:    buildCommit,
		BuildTime: buildTime,
	}
}

// String renders the version info as a stable, human-readable block.
func (v VersionInfo) String() string {
	return strings.Join([]string{
		fmt.Sprintf("%s %s", v.Name, v.Version),
		"Go version: " + v.GoVersion,
		"Build environment: " + v.BuildEnv,
		"Git commit: " + v.Commit,
		"Build time: " + v.BuildTime,
	}, "\n")
}
