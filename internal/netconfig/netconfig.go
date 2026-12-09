// Package netconfig builds HTTP clients that follow the upstream proxy
// setting: no proxy, the system proxy, or a manually configured address.
package netconfig

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Modes accepted by ProxyFunc.
const (
	// ModeSystem uses the operating system's proxy settings, including the
	// HTTPS_PROXY/HTTP_PROXY environment variables.
	ModeSystem = "system"
	// ModeNone disables proxying.
	ModeNone = "none"
	// ModeManual uses the configured proxy address.
	ModeManual = "manual"
)

// ProxyFunc returns the proxy function for mode. A nil function means no
// proxy; the system mode returns http.ProxyFromEnvironment.
func ProxyFunc(mode, rawURL string) (func(*http.Request) (*url.URL, error), error) {
	switch strings.TrimSpace(mode) {
	case "", ModeSystem:
		return http.ProxyFromEnvironment, nil
	case ModeNone:
		return nil, nil
	case ModeManual:
		parsed, err := url.Parse(strings.TrimSpace(rawURL))
		if err != nil {
			return nil, fmt.Errorf("netconfig: invalid proxy URL: %w", err)
		}
		if parsed.Scheme != "http" && parsed.Scheme != "https" && parsed.Scheme != "socks5" {
			return nil, fmt.Errorf("netconfig: unsupported proxy scheme %q", parsed.Scheme)
		}
		if parsed.Host == "" {
			return nil, fmt.Errorf("netconfig: proxy URL has no host")
		}
		return http.ProxyURL(parsed), nil
	default:
		return nil, fmt.Errorf("netconfig: unknown proxy mode %q", mode)
	}
}

// NewClient builds an HTTP client for the proxy mode.
func NewClient(mode, rawURL string, timeout time.Duration) (*http.Client, error) {
	proxy, err := ProxyFunc(mode, rawURL)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{Proxy: proxy}
	return &http.Client{Transport: transport, Timeout: timeout}, nil
}
