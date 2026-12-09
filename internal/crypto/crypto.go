// Package crypto provides the cryptographic primitives used by the vault
// format and the one-shot WinAuth importer.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/sha1"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
	//nolint:staticcheck // WinAuth password-layer compatibility requires Blowfish.
	"golang.org/x/crypto/blowfish"
	"golang.org/x/crypto/pbkdf2"
)

const (
	// Argon2KeyLen is the derived vault key length in bytes.
	Argon2KeyLen = 32
	// PBKDF2Iterations is the WinAuth password-layer iteration count.
	PBKDF2Iterations = 2000
	// PBKDF2KeyLen is the WinAuth password-layer output length in bytes.
	PBKDF2KeyLen = 256
	// AESGCMKeyLen is the AES-256-GCM key length in bytes.
	AESGCMKeyLen = 32
	// AESGCMNonceLen is the AES-GCM nonce length used by the vault.
	AESGCMNonceLen = 12
)

// Errors returned for invalid cryptographic input.
var (
	ErrInvalidArgon2Params = errors.New("crypto: invalid Argon2 parameters")
	ErrEmptySalt           = errors.New("crypto: empty salt")
	ErrInvalidKeyLength    = errors.New("crypto: invalid key length")
	ErrInvalidNonceLength  = errors.New("crypto: invalid nonce length")
	ErrInvalidPadding      = errors.New("crypto: invalid ISO10126 padding")
	ErrInvalidCiphertext   = errors.New("crypto: invalid ciphertext length")
)

// Argon2Params configures the Argon2id key derivation.
type Argon2Params struct {
	MemoryKiB   uint32
	Iterations  uint32
	Parallelism uint8
}

// DefaultArgon2Params returns the vault defaults: 64 MiB, 3 iterations,
// 1 lane.
func DefaultArgon2Params() Argon2Params {
	return Argon2Params{MemoryKiB: 65536, Iterations: 3, Parallelism: 1}
}

// DeriveArgon2Key derives a 32-byte key with Argon2id.
func DeriveArgon2Key(password, salt []byte, params Argon2Params) ([]byte, error) {
	if len(salt) == 0 {
		return nil, ErrEmptySalt
	}
	if params.Iterations < 1 || params.Parallelism < 1 {
		return nil, ErrInvalidArgon2Params
	}
	// Argon2 requires at least 8 KiB per lane.
	if params.MemoryKiB < 8*uint32(params.Parallelism) {
		return nil, ErrInvalidArgon2Params
	}
	return argon2.IDKey(password, salt, params.Iterations, params.MemoryKiB, params.Parallelism, Argon2KeyLen), nil
}

// DerivePBKDF2Key derives a key with PBKDF2-HMAC-SHA1, as used by the
// WinAuth password layer.
func DerivePBKDF2Key(password, salt []byte, iterations, keyLen int) []byte {
	return pbkdf2.Key(password, salt, iterations, keyLen, sha1.New)
}

// DeriveLegacyKey derives the WinAuth v2 password-layer key
// MD5(salt || password).
func DeriveLegacyKey(password, salt []byte) []byte {
	hash := md5.New()
	hash.Write(salt)
	hash.Write(password)
	return hash.Sum(nil)
}

// SealAESGCM encrypts plaintext with AES-256-GCM.
func SealAESGCM(key, nonce, plaintext, additionalData []byte) ([]byte, error) {
	gcm, err := newGCM(key, nonce)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, plaintext, additionalData), nil
}

// OpenAESGCM decrypts ciphertext with AES-256-GCM.
func OpenAESGCM(key, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	gcm, err := newGCM(key, nonce)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, additionalData)
	if err != nil {
		return nil, fmt.Errorf("crypto: decrypting AES-GCM: %w", err)
	}
	return plaintext, nil
}

// newGCM builds an AES-256-GCM instance and validates the key and nonce.
func newGCM(key, nonce []byte) (cipher.AEAD, error) {
	if len(key) != AESGCMKeyLen {
		return nil, ErrInvalidKeyLength
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: building AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: building GCM: %w", err)
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, ErrInvalidNonceLength
	}
	return gcm, nil
}

// DecryptBlowfishECBISO10126 decrypts a WinAuth password-layer payload.
// Keys longer than 56 bytes (up to WinAuth's 256-byte PBKDF2 output) are
// consumed cyclically by the key schedule; passing a zero salt selects the
// standard Blowfish key schedule while still allowing long keys.
func DecryptBlowfishECBISO10126(key, ciphertext []byte) ([]byte, error) {
	if len(key) == 0 {
		return nil, ErrInvalidKeyLength
	}
	if len(ciphertext) == 0 || len(ciphertext)%blowfish.BlockSize != 0 {
		return nil, ErrInvalidCiphertext
	}

	block, err := blowfish.NewSaltedCipher(key, make([]byte, 2*blowfish.BlockSize))
	if err != nil {
		return nil, fmt.Errorf("crypto: expanding Blowfish key: %w", err)
	}

	plaintext := make([]byte, len(ciphertext))
	for offset := 0; offset < len(ciphertext); offset += blowfish.BlockSize {
		block.Decrypt(plaintext[offset:offset+blowfish.BlockSize], ciphertext[offset:offset+blowfish.BlockSize])
	}

	padLen := int(plaintext[len(plaintext)-1])
	if padLen < 1 || padLen > blowfish.BlockSize {
		return nil, ErrInvalidPadding
	}
	return plaintext[:len(plaintext)-padLen], nil
}
