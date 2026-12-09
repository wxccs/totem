package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func readFixture(t *testing.T, name string, target any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", name))
	if err != nil {
		t.Fatalf("reading fixture %s: %v", name, err)
	}
	if err := json.Unmarshal(data, target); err != nil {
		t.Fatalf("parsing fixture %s: %v", name, err)
	}
}

func TestPBKDF2RFC6070Vectors(t *testing.T) {
	tests := []struct {
		password string
		salt     string
		iter     int
		keyLen   int
		expected string
	}{
		{"password", "salt", 1, 20, "0c60c80f961f0e71f3a9b524af6012062fe037a6"},
		{"password", "salt", 2, 20, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"},
		{"password", "salt", 4096, 20, "4b007901b765489abead49d926f721d065a429c1"},
		{
			"passwordPASSWORDpassword",
			"saltSALTsaltSALTsaltSALTsaltSALTsalt",
			4096, 25,
			"3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038",
		},
	}

	for _, tt := range tests {
		got := DerivePBKDF2Key([]byte(tt.password), []byte(tt.salt), tt.iter, tt.keyLen)
		if hexOf(got) != tt.expected {
			t.Errorf("PBKDF2(%q, %q, %d, %d) = %s, want %s",
				tt.password, tt.salt, tt.iter, tt.keyLen, hexOf(got), tt.expected)
		}
	}
}

func TestArgon2IDFixture(t *testing.T) {
	var fixture struct {
		Password    string `json:"password"`
		SaltHex     string `json:"salt_hex"`
		MemoryKiB   uint32 `json:"memoryKiB"`
		Iterations  uint32 `json:"iterations"`
		Parallelism uint8  `json:"parallelism"`
		KeyLen      uint32 `json:"keyLen"`
		ExpectedHex string `json:"expected_hex"`
	}
	readFixture(t, "argon2id.json", &fixture)

	salt, err := hex.DecodeString(fixture.SaltHex)
	if err != nil {
		t.Fatalf("decoding salt: %v", err)
	}
	got, err := DeriveArgon2Key([]byte(fixture.Password), salt, Argon2Params{
		MemoryKiB:   fixture.MemoryKiB,
		Iterations:  fixture.Iterations,
		Parallelism: fixture.Parallelism,
	})
	if err != nil {
		t.Fatalf("DeriveArgon2Key: %v", err)
	}
	if hexOf(got) != fixture.ExpectedHex {
		t.Errorf("Argon2id = %s, want %s", hexOf(got), fixture.ExpectedHex)
	}
}

func TestArgon2ParamsValidation(t *testing.T) {
	password := []byte("password")
	salt := []byte("0123456789abcdef")

	tests := []struct {
		name   string
		salt   []byte
		params Argon2Params
	}{
		{"empty salt", nil, Argon2Params{MemoryKiB: 1024, Iterations: 2, Parallelism: 1}},
		{"zero iterations", salt, Argon2Params{MemoryKiB: 1024, Iterations: 0, Parallelism: 1}},
		{"zero parallelism", salt, Argon2Params{MemoryKiB: 1024, Iterations: 2, Parallelism: 0}},
		{"insufficient memory", salt, Argon2Params{MemoryKiB: 8, Iterations: 2, Parallelism: 2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := DeriveArgon2Key(password, tt.salt, tt.params); err == nil {
				t.Error("DeriveArgon2Key unexpectedly succeeded")
			}
		})
	}
}

func TestAESGCMRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, AESGCMKeyLen)
	nonce := bytes.Repeat([]byte{0x24}, AESGCMNonceLen)
	plaintext := []byte("vault plaintext fixture")
	aad := []byte("totem vault header")

	ciphertext, err := SealAESGCM(key, nonce, plaintext, aad)
	if err != nil {
		t.Fatalf("SealAESGCM: %v", err)
	}

	opened, err := OpenAESGCM(key, nonce, ciphertext, aad)
	if err != nil {
		t.Fatalf("OpenAESGCM: %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Errorf("round trip = %q, want %q", opened, plaintext)
	}

	tampered := append([]byte(nil), ciphertext...)
	tampered[0] ^= 0xff
	if _, err := OpenAESGCM(key, nonce, tampered, aad); err == nil {
		t.Error("tampered ciphertext unexpectedly opened")
	}
	if _, err := OpenAESGCM(key, nonce, ciphertext, []byte("different aad")); err == nil {
		t.Error("wrong additional data unexpectedly opened")
	}
	if _, err := OpenAESGCM(bytes.Repeat([]byte{0x43}, AESGCMKeyLen), nonce, ciphertext, aad); err == nil {
		t.Error("wrong key unexpectedly opened")
	}
}

func TestAESGCMValidation(t *testing.T) {
	nonce := bytes.Repeat([]byte{0x24}, AESGCMNonceLen)

	if _, err := SealAESGCM(make([]byte, 16), nonce, []byte("data"), nil); err == nil {
		t.Error("16-byte key unexpectedly accepted")
	}
	if _, err := SealAESGCM(make([]byte, AESGCMKeyLen), make([]byte, 8), []byte("data"), nil); err == nil {
		t.Error("8-byte nonce unexpectedly accepted")
	}
}

func TestBlowfishISO10126Fixture(t *testing.T) {
	var fixture struct {
		KeyHex                  string `json:"key_hex"`
		PlaintextB64            string `json:"plaintext_b64"`
		CiphertextHex           string `json:"ciphertext_hex"`
		BadPaddingCiphertextHex string `json:"bad_padding_ciphertext_hex"`
	}
	readFixture(t, "blowfish_iso10126.json", &fixture)

	key, err := hex.DecodeString(fixture.KeyHex)
	if err != nil {
		t.Fatalf("decoding key: %v", err)
	}
	ciphertext, err := hex.DecodeString(fixture.CiphertextHex)
	if err != nil {
		t.Fatalf("decoding ciphertext: %v", err)
	}
	plaintext, err := base64.StdEncoding.DecodeString(fixture.PlaintextB64)
	if err != nil {
		t.Fatalf("decoding plaintext: %v", err)
	}

	got, err := DecryptBlowfishECBISO10126(key, ciphertext)
	if err != nil {
		t.Fatalf("DecryptBlowfishECBISO10126: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Errorf("decrypted = %q, want %q", got, plaintext)
	}

	badPadding, err := hex.DecodeString(fixture.BadPaddingCiphertextHex)
	if err != nil {
		t.Fatalf("decoding bad padding ciphertext: %v", err)
	}
	if _, err := DecryptBlowfishECBISO10126(key, badPadding); err == nil {
		t.Error("invalid ISO10126 padding unexpectedly accepted")
	}
}

func TestBlowfishValidation(t *testing.T) {
	key := make([]byte, 256)
	if _, err := DecryptBlowfishECBISO10126(nil, make([]byte, 8)); err == nil {
		t.Error("empty key unexpectedly accepted")
	}
	if _, err := DecryptBlowfishECBISO10126(key, make([]byte, 7)); err == nil {
		t.Error("non-block-aligned ciphertext unexpectedly accepted")
	}
	if _, err := DecryptBlowfishECBISO10126(key, nil); err == nil {
		t.Error("empty ciphertext unexpectedly accepted")
	}
}

func TestLegacyKeyDerivation(t *testing.T) {
	password := []byte("totem-fixture-password-do-not-use")
	salt, err := hex.DecodeString("0011223344556677")
	if err != nil {
		t.Fatal(err)
	}
	got := DeriveLegacyKey(password, salt)
	if hexOf(got) != "d0b2befc3b69fd46b655fc23ed254cc5" {
		t.Errorf("legacy key = %s", hexOf(got))
	}
}

func hexOf(data []byte) string {
	return hex.EncodeToString(data)
}
