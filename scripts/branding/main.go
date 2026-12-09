// Command branding renders the Totem logo, preset icon and tray glyph.
//
// Usage: go run ./scripts/branding
package main

import (
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
)

const supersample = 4

// brandColors are the logo's gradient endpoints.
var (
	topColor    = color.NRGBA{R: 0x4f, G: 0x7d, B: 0xff, A: 0xff}
	bottomColor = color.NRGBA{R: 0x1d, G: 0x4e, B: 0xd8, A: 0xff}
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "branding:", err)
		os.Exit(1)
	}
}

// backgroundShape selects the badge behind the glyph.
type backgroundShape int

const (
	// shapeNone draws the monochrome glyph only, for template icons.
	shapeNone backgroundShape = iota
	// shapeRounded draws the rounded-square repository logo.
	shapeRounded
	// shapeCircle draws a circular badge for the preset icon library,
	// where avatars clip their image to a circle.
	shapeCircle
)

func run() error {
	if err := writeLogo("assets/icons/totem-logo.png", 512, shapeRounded); err != nil {
		return err
	}
	if err := writeLogo("assets/icons/presets/totem.png", 256, shapeCircle); err != nil {
		return err
	}
	if err := writeLogo("assets/icons/tray.png", 32, shapeNone); err != nil {
		return err
	}
	return nil
}

// writeLogo renders the mark at size with the given background shape.
func writeLogo(path string, size int, shape backgroundShape) error {
	canvas := image.NewNRGBA(image.Rect(0, 0, size, size))
	s := float64(size)

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			var sumR, sumG, sumB, sumA float64
			for sy := 0; sy < supersample; sy++ {
				for sx := 0; sx < supersample; sx++ {
					fx := (float64(x) + (float64(sx)+0.5)/supersample) / s
					fy := (float64(y) + (float64(sy)+0.5)/supersample) / s
					cr, cg, cb, ca := sample(fx, fy, shape)
					af := float64(ca)
					sumR += float64(cr) * af
					sumG += float64(cg) * af
					sumB += float64(cb) * af
					sumA += af
				}
			}
			if sumA == 0 {
				continue
			}
			n := float64(supersample * supersample)
			canvas.SetNRGBA(x, y, color.NRGBA{
				R: clamp8(sumR / sumA),
				G: clamp8(sumG / sumA),
				B: clamp8(sumB / sumA),
				A: clamp8(sumA / n),
			})
		}
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	if err := png.Encode(file, canvas); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	fmt.Println("wrote", path)
	return nil
}

// sample returns the color at normalized coordinates.
func sample(x, y float64, shape backgroundShape) (uint8, uint8, uint8, uint8) {
	if shape != shapeNone {
		inside := false
		switch shape {
		case shapeRounded:
			inside = insideRoundedRect(x, y, 0.06, 0.06, 0.94, 0.94, 0.22)
		case shapeCircle:
			inside = dist(x, y, 0.5, 0.5) <= 0.47
		}
		if !inside {
			return 0, 0, 0, 0
		}
		if insideGlyph(x, y) {
			return 0xff, 0xff, 0xff, 0xff
		}
		t := (y - 0.06) / 0.88
		if t < 0 {
			t = 0
		}
		if t > 1 {
			t = 1
		}
		return lerp8(topColor.R, bottomColor.R, t),
			lerp8(topColor.G, bottomColor.G, t),
			lerp8(topColor.B, bottomColor.B, t), 0xff
	}
	if insideGlyph(x, y) {
		return 0, 0, 0, 0xff
	}
	return 0, 0, 0, 0
}

// insideGlyph reports whether (x,y) is inside the keyhole-and-bar mark: a
// ring-topped stem standing on a crossbar, the digital heir of a totem.
func insideGlyph(x, y float64) bool {
	// Ring.
	if dist(x, y, 0.5, 0.335) <= 0.105 && dist(x, y, 0.5, 0.335) >= 0.058 {
		return true
	}
	// Stem.
	if insideRoundedRect(x, y, 0.445, 0.36, 0.555, 0.665, 0.045) {
		return true
	}
	// Crossbar.
	if insideRoundedRect(x, y, 0.30, 0.60, 0.70, 0.705, 0.05) {
		return true
	}
	return false
}

// insideRoundedRect reports whether (x,y) lies in the rounded rectangle.
func insideRoundedRect(x, y, x0, y0, x1, y1, radius float64) bool {
	if x < x0 || x > x1 || y < y0 || y > y1 {
		return false
	}
	cx := math.Min(math.Max(x, x0+radius), x1-radius)
	cy := math.Min(math.Max(y, y0+radius), y1-radius)
	return dist(x, y, cx, cy) <= radius
}

// dist returns the Euclidean distance.
func dist(x, y, cx, cy float64) float64 {
	return math.Hypot(x-cx, y-cy)
}

// lerp8 linearly interpolates two 8-bit channel values.
func lerp8(a, b uint8, t float64) uint8 {
	return clamp8(float64(a) + (float64(b)-float64(a))*t)
}

// clamp8 clamps and rounds a channel value.
func clamp8(v float64) uint8 {
	if v < 0 {
		return 0
	}
	if v > 255 {
		return 255
	}
	return uint8(math.Round(v))
}
