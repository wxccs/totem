package otp

import "testing"

func TestEncodeBase32NoPadding(t *testing.T) {
	// RFC 4648 section 10 test vectors, padding removed.
	tests := map[string]string{
		"":       "",
		"f":      "MY",
		"fo":     "MZXQ",
		"foo":    "MZXW6",
		"foob":   "MZXW6YQ",
		"fooba":  "MZXW6YTB",
		"foobar": "MZXW6YTBOI",
	}
	for input, want := range tests {
		if got := EncodeBase32([]byte(input)); got != want {
			t.Errorf("EncodeBase32(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestDecodeBase32Sanitizes(t *testing.T) {
	tests := map[string]string{
		"MZXW6YTBOI":       "foobar",
		"mzxw6ytboi":       "foobar",
		"MZXW 6YTB OI":     "foobar",
		"mzxw-6ytb-oi":     "foobar",
		" MZXW-6YTB-OI ":   "foobar",
		"MZXW6YTBOI======": "foobar",
		"MZXW6===":         "foo",
		"MZXQ====":         "fo",
		"MY======":         "f",
	}
	for input, want := range tests {
		got, err := DecodeBase32(input)
		if err != nil {
			t.Errorf("DecodeBase32(%q): %v", input, err)
			continue
		}
		if string(got) != want {
			t.Errorf("DecodeBase32(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestDecodeBase32DropsResidualBits(t *testing.T) {
	// "MZXW" carries four residual bits that do not form a byte; they are
	// discarded rather than rejected.
	got, err := DecodeBase32("MZXW")
	if err != nil {
		t.Fatalf("DecodeBase32(MZXW): %v", err)
	}
	if string(got) != "fo" {
		t.Errorf("DecodeBase32(MZXW) = %q, want %q", got, "fo")
	}

	// A single character is five bits: no complete byte remains.
	got, err = DecodeBase32("M")
	if err != nil {
		t.Fatalf("DecodeBase32(M): %v", err)
	}
	if len(got) != 0 {
		t.Errorf("DecodeBase32(M) = %q, want empty", got)
	}
}

func TestDecodeBase32RejectsIllegalCharacters(t *testing.T) {
	for _, input := range []string{"MZXW1", "M=ZXW", "MZXW!", "MZXW6YTB0I"} {
		if _, err := DecodeBase32(input); err == nil {
			t.Errorf("DecodeBase32(%q) unexpectedly succeeded", input)
		}
	}
}
