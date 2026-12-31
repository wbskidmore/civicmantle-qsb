package pqcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
)

const (
	EnvelopeAlgorithm = "NIST-FIPS-203-ML-KEM-1024+HKDF-SHA384+AES-256-GCM"
	hkdfInfo          = "state-qsb-degraded-intake-envelope-v1"
)

// PQEnvelope stores a payload encrypted with AES-256-GCM using a key derived from
// a real NIST FIPS 203 ML-KEM-1024 encapsulation (Go 1.24 crypto/mlkem).
type PQEnvelope struct {
	Algorithm     string `json:"algorithm"`
	KEMCiphertext string `json:"kem_ciphertext_b64"`
	Salt          string `json:"salt_b64"`
	Nonce         string `json:"nonce_b64"`
	Ciphertext    string `json:"ciphertext_b64"`
}

// GenerateEnvelopeKeyPair generates a NIST FIPS 203 ML-KEM-1024 key pair.
func GenerateEnvelopeKeyPair() (*mlkem.DecapsulationKey1024, *mlkem.EncapsulationKey1024, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, nil, fmt.Errorf("generate ml-kem-1024 key: %w", err)
	}
	return dk, dk.EncapsulationKey(), nil
}

// SealEnvelope encapsulates a fresh shared secret with ML-KEM-1024, derives a
// 256-bit AES key via HKDF-SHA384, and encrypts plaintext with AES-256-GCM.
func SealEnvelope(ek *mlkem.EncapsulationKey1024, plaintext, aad []byte) (*PQEnvelope, error) {
	if ek == nil {
		return nil, errors.New("nil encapsulation key")
	}

	sharedSecret, kemCT := ek.Encapsulate()

	salt := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}

	aesKey, err := hkdf.Key(sha512.New384, sharedSecret, salt, hkdfInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("derive aes key: %w", err)
	}

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("new aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	ct := gcm.Seal(nil, nonce, plaintext, aad)

	return &PQEnvelope{
		Algorithm:     EnvelopeAlgorithm,
		KEMCiphertext: base64.StdEncoding.EncodeToString(kemCT),
		Salt:          base64.StdEncoding.EncodeToString(salt),
		Nonce:         base64.StdEncoding.EncodeToString(nonce),
		Ciphertext:    base64.StdEncoding.EncodeToString(ct),
	}, nil
}

// OpenEnvelope decapsulates the ML-KEM-1024 shared secret and decrypts the AES-256-GCM payload.
func OpenEnvelope(dk *mlkem.DecapsulationKey1024, env *PQEnvelope, aad []byte) ([]byte, error) {
	if dk == nil || env == nil {
		return nil, errors.New("nil decapsulation key or envelope")
	}

	kemCT, err := base64.StdEncoding.DecodeString(env.KEMCiphertext)
	if err != nil {
		return nil, fmt.Errorf("decode kem ciphertext: %w", err)
	}
	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil {
		return nil, fmt.Errorf("decode salt: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, fmt.Errorf("decode nonce: %w", err)
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext: %w", err)
	}

	sharedSecret, err := dk.Decapsulate(kemCT)
	if err != nil {
		return nil, fmt.Errorf("ml-kem-1024 decapsulate: %w", err)
	}

	aesKey, err := hkdf.Key(sha512.New384, sharedSecret, salt, hkdfInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("derive aes key: %w", err)
	}

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("new aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, fmt.Errorf("aes-256-gcm open failed (tampered or wrong key): %w", err)
	}
	return plaintext, nil
}
