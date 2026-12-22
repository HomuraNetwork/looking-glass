package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"testing"

	"hlg/internal/config"
	"hlg/internal/keyset"
)

func TestLiveKeyReplacement(t *testing.T) {
	key := func(id string) config.Key {
		pair, err := ecdh.P384().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return config.Key{KID: id, Use: "admin_verify", Alg: "ES384", PublicKey: base64.RawURLEncoding.EncodeToString(pair.PublicKey().Bytes())}
	}
	old, next := key("old"), key("new")
	active := &config.SignedBundle{NodeID: "edge", Version: 1, Keyset: []config.Key{old}}
	both, err := keyset.New([]config.Key{old, next})
	if err != nil {
		t.Fatal(err)
	}
	runner := &syncRunner{cfg: config.Config{RemoteBundle: active}, keys: both}
	updated := *active
	updated.Version++
	updated.Keyset = []config.Key{next}
	updated.Limits.IperfPortMin++
	if applied, err := runner.applyLiveConfig(active, &updated); err != nil || applied || runner.cfg.RemoteBundle != active {
		t.Fatal("staged settings must not be acknowledged")
	}
	updated.Limits = active.Limits
	if applied, err := runner.applyLiveConfig(active, &updated); err != nil || !applied || runner.cfg.RemoteBundle != &updated {
		t.Fatal("key-only update did not go live")
	}
	if _, err := both.PublicKey("new", "admin_verify"); err != nil {
		t.Fatal(err)
	}
	if _, err := both.PublicKey("old", "admin_verify"); err == nil {
		t.Fatal("retired key still trusted")
	}
}
