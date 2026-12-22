package signing

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"math/big"
)

// ParsePublicKey binds the algorithm to the configured key, never to a token.
func ParsePublicKey(alg, encoded string) (crypto.PublicKey, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	switch alg {
	case "ES384":
		return ecdsa.ParseUncompressedPublicKey(elliptic.P384(), raw)
	case "Ed25519": // Existing installations keep their keys until the operator rotates them.
		if len(raw) == ed25519.PublicKeySize {
			return ed25519.PublicKey(raw), nil
		}
	}
	return nil, errors.New("invalid signing key or algorithm")
}

// WebCrypto emits fixed-width r || s for ES384, not ASN.1 DER.
func Verify(key crypto.PublicKey, message, signature []byte) bool {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		if k == nil || k.Curve != elliptic.P384() || len(signature) != 96 {
			return false
		}
		digest := sha512.Sum384(message)
		return ecdsa.Verify(k, digest[:], new(big.Int).SetBytes(signature[:48]), new(big.Int).SetBytes(signature[48:]))
	case ed25519.PublicKey:
		return len(k) == ed25519.PublicKeySize && ed25519.Verify(k, message, signature)
	}
	return false
}
