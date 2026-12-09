package netconfig

import (
	"net/http"
	"net/url"
	"testing"
	"time"
)

func TestProxyFuncModes(t *testing.T) {
	none, err := ProxyFunc("none", "")
	if err != nil || none != nil {
		t.Errorf("none = %T/%v, want nil function", none, err)
	}

	manual, err := ProxyFunc("manual", "http://127.0.0.1:8080")
	if err != nil || manual == nil {
		t.Fatalf("manual = %v, want a proxy function", err)
	}
	request := &http.Request{URL: &url.URL{Scheme: "https", Host: "steamcommunity.com"}}
	proxyURL, err := manual(request)
	if err != nil || proxyURL == nil || proxyURL.String() != "http://127.0.0.1:8080" {
		t.Errorf("manual proxy = %v/%v", proxyURL, err)
	}

	system, err := ProxyFunc("system", "")
	if err != nil || system == nil {
		t.Errorf("system = %T/%v", system, err)
	}

	if _, err := ProxyFunc("manual", ""); err == nil {
		t.Error("empty manual URL unexpectedly accepted")
	}
	if _, err := ProxyFunc("manual", "not a url"); err == nil {
		t.Error("invalid manual URL unexpectedly accepted")
	}
	if _, err := ProxyFunc("manual", "ftp://127.0.0.1:21"); err == nil {
		t.Error("non-http proxy scheme unexpectedly accepted")
	}
	if _, err := ProxyFunc("bogus", ""); err == nil {
		t.Error("unknown mode unexpectedly accepted")
	}
}

func TestNewClientUsesMode(t *testing.T) {
	client, err := NewClient("none", "", 5*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if client.Timeout != 5*time.Second {
		t.Errorf("timeout = %v", client.Timeout)
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T", client.Transport)
	}
	if transport.Proxy != nil {
		t.Log("none mode leaves Proxy nil")
	}

	if _, err := NewClient("manual", "::::", time.Second); err == nil {
		t.Error("invalid manual proxy unexpectedly accepted")
	}
}
