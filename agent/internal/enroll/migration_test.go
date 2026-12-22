package enroll

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"path/filepath"
	"testing"

	"hlg/internal/config"
)

func TestPrepareIdentityResumesWithoutLosingOldCertificates(t *testing.T) {
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	old := identityFile{PublicKey: enc.EncodeToString(pub), PrivateKey: enc.EncodeToString(priv),
		EncryptionPublicKey: enc.EncodeToString(recipient.PublicKey().Bytes()), EncryptionPrivateKey: enc.EncodeToString(recipient.Bytes())}
	if err := writeIdentity(filepath.Join(dir, "agent-identity.json"), old); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{DataDir: dir, NodeID: "node"}
	offer := KeyOffer{Identity: old.PublicKey, Recipient: old.EncryptionPublicKey}
	proof, err := NewClient(cfg).prepareIdentity(offer, "first")
	if err != nil {
		t.Fatal(err)
	}
	sig, err := enc.DecodeString(proof.Proof)
	signed := "hlg-migrate-v1\nfirst\nnode\n" + proof.Identity + "\n" + proof.Recipient
	if err != nil || !ed25519.Verify(pub, []byte(signed), sig) {
		t.Fatal("invalid migration proof")
	}
	client := NewClient(cfg)
	retry, err := client.prepareIdentity(offer, "second")
	if err != nil || retry.Proof == proof.Proof || retry.Identity != proof.Identity || retry.Recipient != proof.Recipient {
		t.Fatal("retry did not reuse the staged identity")
	}
	for _, key := range []string{offer.Recipient, proof.Recipient} {
		raw := encryptedEnvelopeForTest(t, key, config.CertificateBundle{NodeID: cfg.NodeID})
		bundle, err := client.decodeCertificateBundle(raw)
		if err != nil || bundle.NodeID != cfg.NodeID {
			t.Fatalf("certificate delivery failed: %v", err)
		}
	}
	if _, err := client.prepareIdentity(KeyOffer{Identity: "wrong", Recipient: proof.Recipient}, "third"); err == nil {
		t.Fatal("accepted a different node")
	}
	current, err := client.prepareIdentity(KeyOffer{Identity: proof.Identity, Recipient: proof.Recipient}, "third")
	if err != nil || current.Proof != "" || current.Identity != proof.Identity {
		t.Fatal("already migrated identity replaced")
	}
}
