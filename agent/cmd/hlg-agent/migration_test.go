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

func TestLivePolicyReload(t *testing.T) {
	active := &config.SignedBundle{NodeID: "a", Domain: "a.example", Version: 1}
	runner := &syncRunner{cfg: config.Config{RemoteBundle: active}}
	var published config.Config
	runner.loadSettings = func(b *config.SignedBundle) (config.Config, error) {
		return config.Config{DynamicIP: b.DynamicIP, Features: b.Features, Limits: b.Limits}, nil
	}
	runner.publish = func(next config.Config) { published = next }
	next := *active
	next.DynamicIP = true
	next.Features = map[string]bool{"ping": true}
	next.Limits.JobTimeoutSec = 22
	next.Limits.IperfPortMin = 32000
	next.Version++
	if ok, err := runner.applyLiveConfig(active, &next); err != nil || !ok || !published.DynamicIP || !published.Features["ping"] || published.Limits.JobTimeoutSec != 22 || runner.runningBundle() != &next {
		t.Fatal("new policy did not reach handlers")
	}
	staged := next
	staged.Domain = "b.example"
	staged.Version++
	staged.Features = map[string]bool{"mtr": true}
	if ok, err := runner.applyLiveConfig(&next, &staged); err != nil || ok || published.RemoteBundle != &next || runner.runningBundle() != &next {
		t.Fatal("domain change partially published")
	}
}
