package updatecheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCheckFindsNewerRelease(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tag_name":"v1.3.0","html_url":"https://example/releases/v1.3.0"}`))
	}))
	defer server.Close()

	result, err := Check(context.Background(), server.URL, "1.2.0")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !result.UpdateAvailable || result.LatestVersion != "1.3.0" {
		t.Errorf("result = %+v", result)
	}
}

func TestCheckReportsUpToDate(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"tag_name":"v1.2.0","html_url":"https://example/releases/v1.2.0"}`))
	}))
	defer server.Close()

	result, err := Check(context.Background(), server.URL, "1.2.0")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if result.UpdateAvailable {
		t.Errorf("update reported for the same version: %+v", result)
	}
}

func TestCheckHandlesDevAndInvalidTags(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"tag_name":"v2.0.0"}`))
	}))
	defer server.Close()

	result, err := Check(context.Background(), server.URL, "dev")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if result.UpdateAvailable {
		t.Error("dev build reported an update")
	}
}

func TestCheckReportsHTTPFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer server.Close()

	if _, err := Check(context.Background(), server.URL, "1.2.0"); err == nil {
		t.Error("HTTP failure unexpectedly succeeded")
	}
}

func TestParseVersion(t *testing.T) {
	major, minor, patch, ok := parseVersion("v1.2.3")
	if !ok || major != 1 || minor != 2 || patch != 3 {
		t.Errorf("parseVersion = %d.%d.%d/%v", major, minor, patch, ok)
	}
	if _, _, _, ok := parseVersion("master"); ok {
		t.Error("non-semver tag unexpectedly parsed")
	}
}
