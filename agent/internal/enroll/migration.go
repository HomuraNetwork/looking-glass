package enroll

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"

	"hlg/internal/config"
)

// The administrator can nudge this pull but cannot supply the candidate keys.
// Only the configured controller can publish them to an authenticated agent.
type KeyOffer struct {
	Keys      []config.Key `json:"keys"`
	Identity  string       `json:"identity"`
	Recipient string       `json:"recipient"`
}
type KeyProof struct {
	Identity  string `json:"identity"`
	Recipient string `json:"recipient"`
	Proof     string `json:"proof,omitempty"`
}

func (c *Client) PrepareKeys(ctx context.Context, challenge string) ([]config.Key, KeyProof, error) {
	endpoint := c.cfg.Controller + "/_lg/control/keyset?migration=" + url.QueryEscape(challenge)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, KeyProof{}, err
	}
	req.Header.Set("authorization", "Bearer "+c.cfg.NodeToken)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, KeyProof{}, err
	}
	defer resp.Body.Close()
	var offer KeyOffer
	if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&offer) != nil || len(offer.Keys) != 3 {
		return nil, KeyProof{}, fmt.Errorf("no pending key migration")
	}
	for _, k := range offer.Keys {
		if k.Alg != "ES384" {
			return nil, KeyProof{}, fmt.Errorf("invalid migration key")
		}
	}
	proof, err := c.prepareIdentity(offer, challenge)
	return offer.Keys, proof, err
}

func (c *Client) prepareIdentity(offer KeyOffer, challenge string) (KeyProof, error) {
	current, err := loadOrCreateIdentity(c.cfg.DataDir)
	if err != nil {
		return KeyProof{}, err
	}
	if current.PublicKey != offer.Identity || current.EncryptionPublicKey != offer.Recipient {
		// A previous migration may already have activated the durable P-384 pair.
		current, err = loadOrCreateIdentity(filepath.Join(c.cfg.DataDir, "p384"))
		if err != nil || current.PublicKey != offer.Identity || current.EncryptionPublicKey != offer.Recipient {
			return KeyProof{}, fmt.Errorf("controller identity mismatch")
		}
	}
	raw, err := base64.RawURLEncoding.DecodeString(current.PublicKey)
	if err != nil {
		return KeyProof{}, err
	}
	if len(raw) == 97 {
		return KeyProof{Identity: current.PublicKey, Recipient: current.EncryptionPublicKey}, nil
	}
	priv, err := base64.RawURLEncoding.DecodeString(current.PrivateKey)
	if err != nil || len(priv) != ed25519.PrivateKeySize || len(raw) != ed25519.PublicKeySize {
		return KeyProof{}, fmt.Errorf("invalid legacy identity")
	}
	// Do not replace the old identity during preparation. Existing encrypted
	// deliveries remain readable if another node prevents the switch.
	next, err := loadOrCreateIdentity(filepath.Join(c.cfg.DataDir, "p384"))
	if err != nil {
		return KeyProof{}, err
	}
	data := "hlg-migrate-v1\n" + challenge + "\n" + c.cfg.NodeID + "\n" + next.PublicKey + "\n" + next.EncryptionPublicKey
	signature := ed25519.Sign(ed25519.PrivateKey(priv), []byte(data))
	return KeyProof{Identity: next.PublicKey, Recipient: next.EncryptionPublicKey, Proof: base64.RawURLEncoding.EncodeToString(signature)}, nil
}
