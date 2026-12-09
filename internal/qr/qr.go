// Package qr decodes QR images from files, data URIs and http(s) URLs.
package qr

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	_ "image/gif"  // register GIF decoding
	_ "image/jpeg" // register JPEG decoding
	_ "image/png"  // register PNG decoding
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
)

// quietZoneMargin is the white border added around QR images before
// decoding.
const quietZoneMargin = 16

// normalizeImage draws img onto a white RGBA canvas with a quiet-zone
// margin. Small images are enlarged with nearest-neighbor sampling because
// the detector needs several pixels per QR module.
func normalizeImage(img image.Image) image.Image {
	bounds := img.Bounds()
	sourceWidth, sourceHeight := bounds.Dx(), bounds.Dy()

	scale := 1
	for (sourceWidth*scale < 320 || sourceHeight*scale < 320) && scale < 4 {
		scale++
	}

	width := sourceWidth*scale + 2*quietZoneMargin
	height := sourceHeight*scale + 2*quietZoneMargin
	canvas := image.NewRGBA(image.Rect(0, 0, width, height))
	draw.Draw(canvas, canvas.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src)

	if scale == 1 {
		draw.Draw(canvas, image.Rect(quietZoneMargin, quietZoneMargin,
			quietZoneMargin+sourceWidth, quietZoneMargin+sourceHeight), img, bounds.Min, draw.Over)
		return canvas
	}

	for y := range sourceHeight * scale {
		sourceY := bounds.Min.Y + y/scale
		for x := range sourceWidth * scale {
			sourceX := bounds.Min.X + x/scale
			canvas.Set(quietZoneMargin+x, quietZoneMargin+y, img.At(sourceX, sourceY))
		}
	}
	return canvas
}

const (
	maxImageBytes = 10 << 20
	httpTimeout   = 10 * time.Second
)

// ErrUnsupportedSource is returned for a source that is neither a file, a
// data URI nor an http(s) URL.
var ErrUnsupportedSource = errors.New("qr: unsupported image source")

// DecodeSource decodes a QR image from a file path, a data URI or an
// http(s) URL.
func DecodeSource(source string) (string, error) {
	return DecodeSourceWith(source, nil)
}

// DecodeSourceWith is DecodeSource with a caller-supplied HTTP client for
// http(s) sources, for example one built from the upstream proxy setting.
func DecodeSourceWith(source string, client *http.Client) (string, error) {
	switch {
	case strings.HasPrefix(source, "data:"):
		return decodeDataURI(source)
	case strings.HasPrefix(source, "http://"), strings.HasPrefix(source, "https://"):
		return decodeURL(source, client)
	case source != "":
		return DecodeFile(source)
	default:
		return "", ErrUnsupportedSource
	}
}

// DecodeFile decodes a QR image from a file path.
func DecodeFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("qr: opening %s: %w", path, err)
	}
	defer func() { _ = file.Close() }()

	img, _, err := image.Decode(io.LimitReader(file, maxImageBytes))
	if err != nil {
		return "", fmt.Errorf("qr: decoding image %s: %w", path, err)
	}
	return decodeImage(img)
}

// decodeDataURI decodes a base64 data URI image.
func decodeDataURI(uri string) (string, error) {
	comma := strings.Index(uri, ",")
	if comma < 0 {
		return "", fmt.Errorf("qr: malformed data URI")
	}
	meta := uri[len("data:"):comma]
	if !strings.Contains(meta, ";base64") {
		return "", fmt.Errorf("qr: data URI is not base64 encoded")
	}
	data, err := base64.StdEncoding.DecodeString(uri[comma+1:])
	if err != nil {
		return "", fmt.Errorf("qr: decoding data URI: %w", err)
	}
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return "", fmt.Errorf("qr: decoding data URI image: %w", err)
	}
	return decodeImage(img)
}

// decodeURL downloads and decodes a QR image.
func decodeURL(rawURL string, client *http.Client) (string, error) {
	if client == nil {
		client = &http.Client{Timeout: httpTimeout}
	}
	response, err := client.Get(rawURL)
	if err != nil {
		return "", fmt.Errorf("qr: fetching %s: %w", rawURL, err)
	}
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("qr: fetching %s: status %s", rawURL, response.Status)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxImageBytes))
	if err != nil {
		return "", fmt.Errorf("qr: reading %s: %w", rawURL, err)
	}
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return "", fmt.Errorf("qr: decoding image from %s: %w", rawURL, err)
	}
	return decodeImage(img)
}

// decodeImage runs the QR decoder over an image. It first tries the regular
// detector, then the pure-barcode path, then a normalized (padded and
// enlarged) copy, because the detector is unreliable on tightly cropped
// images.
func decodeImage(img image.Image) (string, error) {
	var lastErr error
	for _, candidate := range []image.Image{img, normalizeImage(img)} {
		for _, hints := range []map[gozxing.DecodeHintType]any{
			nil,
			{gozxing.DecodeHintType_TRY_HARDER: true},
			{gozxing.DecodeHintType_PURE_BARCODE: true},
		} {
			text, err := decodeBitmap(candidate, hints)
			if err == nil {
				return text, nil
			}
			lastErr = err
		}
	}
	return "", fmt.Errorf("qr: decoding QR code: %w", lastErr)
}

// decodeBitmap runs one decode attempt with the given hints.
func decodeBitmap(img image.Image, hints map[gozxing.DecodeHintType]any) (string, error) {
	bitmap, err := gozxing.NewBinaryBitmapFromImage(img)
	if err != nil {
		return "", fmt.Errorf("preparing bitmap: %w", err)
	}
	result, err := qrcode.NewQRCodeReader().Decode(bitmap, hints)
	if err != nil {
		return "", err
	}
	return result.GetText(), nil
}
