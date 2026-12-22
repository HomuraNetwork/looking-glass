package keyset

import (
	"crypto"
	"errors"
	"fmt"
	"sync"

	"hlg/internal/config"
	"hlg/internal/signing"
)

var (
	ErrUnknownKID = errors.New("unknown kid")
	ErrWrongUse   = errors.New("wrong key use")
	ErrBadKey     = errors.New("bad key")
)

type Keyset struct {
	mu   sync.RWMutex
	keys map[string]entry
}

type entry struct {
	use string
	key crypto.PublicKey
}

func New(keys []config.Key) (*Keyset, error) {
	ks := &Keyset{keys: make(map[string]entry, len(keys))}
	if err := ks.Add(keys); err != nil {
		return nil, err
	}
	return ks, nil
}

func (ks *Keyset) Add(keys []config.Key) error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for _, item := range keys {
		key, err := signing.ParsePublicKey(item.Alg, item.PublicKey)
		if err != nil {
			return fmt.Errorf("%w: %s", ErrBadKey, item.KID)
		}
		ks.keys[item.KID] = entry{use: item.Use, key: key}
	}
	return nil
}

func (ks *Keyset) PublicKey(kid, use string) (crypto.PublicKey, error) {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	found, ok := ks.keys[kid]
	if !ok {
		return nil, ErrUnknownKID
	}
	if found.use != use {
		return nil, ErrWrongUse
	}
	return found.key, nil
}

// Replace publishes a complete verified set in one step for both admin and public handlers.
func (ks *Keyset) Replace(keys []config.Key) error {
	next, err := New(keys)
	if err != nil {
		return err
	}
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.keys = next.keys
	return nil
}
