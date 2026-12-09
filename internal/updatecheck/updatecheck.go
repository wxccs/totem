// Package updatecheck checks the latest GitHub release against the running
// version. It never downloads or replaces binaries.
package updatecheck

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// DefaultReleaseURL is the latest-release endpoint of the project.
const DefaultReleaseURL = "https://api.github.com/repos/wxccs/totem/releases/latest"

// Result reports the outcome of an update check.
type Result struct {
	UpdateAvailable bool
	LatestVersion   string
	ReleaseURL      string
}

// Check queries the release endpoint with the default HTTP client. A dev
// build never reports an update.
func Check(ctx context.Context, releaseURL, currentVersion string) (*Result, error) {
	return CheckWithClient(ctx, nil, releaseURL, currentVersion)
}

// CheckWithClient is Check with a caller-supplied HTTP client, for example
// one built from the upstream proxy setting.
func CheckWithClient(ctx context.Context, client *http.Client, releaseURL, currentVersion string) (*Result, error) {
	if releaseURL == "" {
		releaseURL = DefaultReleaseURL
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, releaseURL, nil)
	if err != nil {
		return nil, fmt.Errorf("updatecheck: building request: %w", err)
	}
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("User-Agent", "totem-update-check")

	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("updatecheck: fetching releases: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("updatecheck: releases endpoint returned %s", response.Status)
	}

	var release struct {
		TagName string `json:"tag_name"`
		HTMLURL string `json:"html_url"`
	}
	if err := json.NewDecoder(response.Body).Decode(&release); err != nil {
		return nil, fmt.Errorf("updatecheck: decoding release: %w", err)
	}

	latest := strings.TrimPrefix(strings.TrimSpace(release.TagName), "v")
	result := &Result{LatestVersion: latest, ReleaseURL: release.HTMLURL}

	current := strings.TrimPrefix(strings.TrimSpace(currentVersion), "v")
	currentMajor, currentMinor, currentPatch, currentOK := parseVersion(current)
	latestMajor, latestMinor, latestPatch, latestOK := parseVersion(latest)
	if !currentOK || !latestOK {
		return result, nil
	}

	switch {
	case latestMajor != currentMajor:
		result.UpdateAvailable = latestMajor > currentMajor
	case latestMinor != currentMinor:
		result.UpdateAvailable = latestMinor > currentMinor
	default:
		result.UpdateAvailable = latestPatch > currentPatch
	}
	return result, nil
}

// parseVersion parses a major.minor.patch version, ignoring pre-release
// suffixes.
func parseVersion(version string) (major, minor, patch int, ok bool) {
	version = strings.TrimPrefix(strings.TrimPrefix(version, "v"), "V")
	version = strings.SplitN(version, "-", 2)[0]
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return 0, 0, 0, false
	}
	values := make([]int, 3)
	for index, part := range parts {
		value, err := strconv.Atoi(part)
		if err != nil || value < 0 {
			return 0, 0, 0, false
		}
		values[index] = value
	}
	return values[0], values[1], values[2], true
}
