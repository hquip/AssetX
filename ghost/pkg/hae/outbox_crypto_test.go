package hae

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestPlatformClientOutboxPayloadEncryption(t *testing.T) {
	client, err := NewPlatformClient(New(), PlatformConfig{URL: "https://assetx.example", Token: "assetx-super-secret-token"})
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte(`{"matches":[{"matched_value":"customer-api-secret"}]}`)
	sealed, err := client.SealOutboxPayload("rule_matches", plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, plaintext) || strings.Contains(string(sealed), "customer-api-secret") || strings.Contains(string(sealed), "assetx-super-secret-token") {
		t.Fatalf("sealed payload contains plaintext or token: %s", sealed)
	}
	opened, err := client.OpenOutboxPayload("rule_matches", sealed)
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("opened=%s err=%v", opened, err)
	}
	if _, err := client.OpenOutboxPayload("ingest", sealed); !errors.Is(err, ErrOutboxPayloadDecrypt) {
		t.Fatalf("kind swap error=%v", err)
	}

	rotated, err := NewPlatformClient(New(), PlatformConfig{URL: "https://assetx.example", Token: "rotated-token"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rotated.OpenOutboxPayload("rule_matches", sealed); !errors.Is(err, ErrOutboxPayloadDecrypt) {
		t.Fatalf("rotated token error=%v", err)
	}
	sealed[0] ^= 1
	if _, err := client.OpenOutboxPayload("rule_matches", sealed); !errors.Is(err, ErrOutboxPayloadDecrypt) {
		t.Fatalf("tamper error=%v", err)
	}
}
