package qr

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	qrcode "github.com/skip2/go-qrcode"
)

const testPayload = "otpauth://totp/Example:test?secret=JBSWY3DPEHPK3PXP"

func encodeTestQR(t *testing.T) []byte {
	t.Helper()
	png, err := qrcode.Encode(testPayload, qrcode.Medium, 256)
	if err != nil {
		t.Fatalf("encoding QR: %v", err)
	}
	return png
}

func TestDecodeImageFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "qr.png")
	if err := os.WriteFile(path, encodeTestQR(t), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := DecodeSource(path)
	if err != nil {
		t.Fatalf("DecodeSource: %v", err)
	}
	if got != testPayload {
		t.Errorf("decoded = %q, want %q", got, testPayload)
	}
}

func TestDecodeDataURI(t *testing.T) {
	png := encodeTestQR(t)
	dataURI := "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)

	got, err := DecodeSource(dataURI)
	if err != nil {
		t.Fatalf("DecodeSource: %v", err)
	}
	if got != testPayload {
		t.Errorf("decoded = %q, want %q", got, testPayload)
	}
}

func TestDecodeHTTPURL(t *testing.T) {
	png := encodeTestQR(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(png)
	}))
	defer server.Close()

	got, err := DecodeSource(server.URL)
	if err != nil {
		t.Fatalf("DecodeSource: %v", err)
	}
	if got != testPayload {
		t.Errorf("decoded = %q, want %q", got, testPayload)
	}
}

func TestDecodeErrors(t *testing.T) {
	if _, err := DecodeSource(filepath.Join(t.TempDir(), "missing.png")); err == nil {
		t.Error("missing file unexpectedly decoded")
	}

	if _, err := DecodeSource("data:image/png;base64,not-base64!!!"); err == nil {
		t.Error("invalid data URI unexpectedly decoded")
	}

	plain := filepath.Join(t.TempDir(), "plain.txt")
	if err := os.WriteFile(plain, []byte("not an image"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeSource(plain); err == nil {
		t.Error("non-image file unexpectedly decoded")
	}
}
