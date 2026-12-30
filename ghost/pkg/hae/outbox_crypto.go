package hae

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const outboxPayloadVersion = 1

var ErrOutboxPayloadDecrypt = errors.New("AssetX outbox payload cannot be decrypted with the configured token")

type outboxPayloadEnvelope struct {
	Version    int    `json:"version"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// SealOutboxPayload encrypts an opaque retry payload without exposing the
// configured AssetX token to callers. The kind is authenticated as associated
// data so an ingest record cannot be replayed as a rule-match record.
func (c *PlatformClient) SealOutboxPayload(kind string, plaintext []byte) ([]byte, error) {
	if !c.Enabled() {
		return nil, errors.New("AssetX integration is not configured")
	}
	aead, err := c.outboxAEAD()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("create AssetX outbox nonce: %w", err)
	}
	ciphertext := aead.Seal(nil, nonce, plaintext, outboxPayloadAAD(kind))
	return json.Marshal(outboxPayloadEnvelope{
		Version:    outboxPayloadVersion,
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
	})
}

// OpenOutboxPayload decrypts a payload produced by SealOutboxPayload. A token
// rotation intentionally makes existing records unreadable; callers should
// mark those records dead instead of retrying them indefinitely.
func (c *PlatformClient) OpenOutboxPayload(kind string, encoded []byte) ([]byte, error) {
	if !c.Enabled() {
		return nil, errors.New("AssetX integration is not configured")
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	var envelope outboxPayloadEnvelope
	if err := decoder.Decode(&envelope); err != nil {
		return nil, ErrOutboxPayloadDecrypt
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, ErrOutboxPayloadDecrypt
	}
	if envelope.Version != outboxPayloadVersion || strings.TrimSpace(envelope.Nonce) == "" || strings.TrimSpace(envelope.Ciphertext) == "" {
		return nil, ErrOutboxPayloadDecrypt
	}
	nonce, err := base64.StdEncoding.DecodeString(envelope.Nonce)
	if err != nil {
		return nil, ErrOutboxPayloadDecrypt
	}
	ciphertext, err := base64.StdEncoding.DecodeString(envelope.Ciphertext)
	if err != nil {
		return nil, ErrOutboxPayloadDecrypt
	}
	aead, err := c.outboxAEAD()
	if err != nil {
		return nil, err
	}
	if len(nonce) != aead.NonceSize() || len(ciphertext) < aead.Overhead() {
		return nil, ErrOutboxPayloadDecrypt
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, outboxPayloadAAD(kind))
	if err != nil {
		return nil, ErrOutboxPayloadDecrypt
	}
	return plaintext, nil
}

func (c *PlatformClient) outboxAEAD() (cipher.AEAD, error) {
	if c == nil || strings.TrimSpace(c.cfg.Token) == "" {
		return nil, errors.New("AssetX integration is not configured")
	}
	key := sha256.Sum256(append([]byte("ghost.assetx.outbox.aes-256-gcm.v1\x00"), []byte(c.cfg.Token)...))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("initialize AssetX outbox cipher: %w", err)
	}
	return cipher.NewGCM(block)
}

func outboxPayloadAAD(kind string) []byte {
	return []byte("ghost.assetx.outbox.v1\x00" + strings.TrimSpace(kind))
}
