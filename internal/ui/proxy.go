package ui

import (
	"net/http"
	"net/url"
	"time"

	"github.com/wxccs/totem/internal/i18n"
	"github.com/wxccs/totem/internal/netconfig"
	"github.com/wxccs/totem/internal/settings"
)

// steamProxy returns the proxy function for Steam requests. An invalid
// manual setting falls back to the system proxy and reports the problem.
func (a *App) steamProxy() func(*http.Request) (*url.URL, error) {
	proxy, err := netconfig.ProxyFunc(a.settings.Proxy.Mode, a.settings.Proxy.URL)
	if err != nil {
		a.errorBanner = i18n.Format("settings.proxy.invalid", map[string]string{
			"error": err.Error(),
		})
		proxy, _ = netconfig.ProxyFunc(netconfig.ModeSystem, "")
	}
	return proxy
}

// upstreamClient builds an HTTP client for one upstream request.
func (a *App) upstreamClient(timeout time.Duration) *http.Client {
	client, err := netconfig.NewClient(a.settings.Proxy.Mode, a.settings.Proxy.URL, timeout)
	if err != nil {
		a.errorBanner = i18n.Format("settings.proxy.invalid", map[string]string{
			"error": err.Error(),
		})
		fallback, _ := netconfig.NewClient(netconfig.ModeSystem, "", timeout)
		return fallback
	}
	return client
}

// validateProxy reports whether the proxy setting is usable.
func validateProxy(proxy settings.ProxySettings) error {
	_, err := netconfig.ProxyFunc(proxy.Mode, proxy.URL)
	return err
}
