// Package organization tells an organisation apart from its address.
//
// An organisation is the first signing key it ever had. Each later key is
// introduced by a statement signed with the key before it, or with a recovery
// key kept offline. A service that remembers the statements it saw recognises
// the organisation after a new address, new keys or a rebuilt server, and
// refuses somebody else who took over the address.
package organization

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/singularityos-lab/sinty-identity/jose"
)

const use = "sinty-organization"

// MaxStatements bounds the work of a service that checks a history.
const MaxStatements = 256

var (
	ErrHistory = errors.New("organization: the history of the keys is not valid")
	ErrOther   = errors.New("organization: the address belongs to another organisation")
	ErrOlder   = errors.New("organization: the history of the keys was rolled back or changed")
)

type statement struct {
	Use          string    `json:"use"`
	Organization string    `json:"org"`
	Key          jose.JWK  `json:"key"`
	Recovery     *jose.JWK `json:"recovery,omitempty"`
	// Previous is the digest of the statement before, so none can be left out.
	Previous string `json:"prev,omitempty"`
	Issued   int64  `json:"iat"`
}

func digest(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Organization is what a valid history says now.
type Organization struct {
	ID       string
	Key      *ecdsa.PublicKey
	Recovery *ecdsa.PublicKey
	History  []string
}

// Document is what a provider publishes at /.well-known/sinty-organization.
type Document struct {
	Version   int      `json:"version"`
	ID        string   `json:"id"`
	Addresses []string `json:"addresses"`
	History   []string `json:"history"`
}

// Found makes the first statement of an organisation.
func Found(key *jose.Key, now time.Time) (string, error) {
	return jose.Sign(key, statement{Use: use, Organization: key.ID, Key: key.JWK(), Issued: now.Unix()})
}

// Next adds a statement signed by signer, which is the key in force or the
// recovery key. A nil recovery keeps the one in force.
func Next(history []string, signer *jose.Key, key jose.JWK, recovery *ecdsa.PublicKey, now time.Time) ([]string, error) {
	o, err := Verify(history)
	if err != nil {
		return nil, err
	}
	if recovery == nil {
		recovery = o.Recovery
	}
	s := statement{Use: use, Organization: o.ID, Key: key, Previous: digest(history[len(history)-1]), Issued: now.Unix()}
	if recovery != nil {
		j := jose.PublicJWK(recovery)
		s.Recovery = &j
	}
	raw, err := jose.Sign(signer, s)
	if err != nil {
		return nil, err
	}
	next := append(append([]string{}, history...), raw)
	if _, err := Verify(next); err != nil {
		return nil, err
	}
	return next, nil
}

func signer(raw string) string {
	head, _, _ := strings.Cut(raw, ".")
	b, err := base64.RawURLEncoding.DecodeString(head)
	var h struct {
		Kid string `json:"kid"`
	}
	if err != nil || json.Unmarshal(b, &h) != nil {
		return ""
	}
	return h.Kid
}

func peek(raw string) (statement, error) {
	var s statement
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return s, ErrHistory
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(b, &s) != nil {
		return s, ErrHistory
	}
	return s, nil
}

func same(a, b *ecdsa.PublicKey) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(b)
}

// Verify reads a whole history, from the first key to the one in force.
func Verify(history []string) (*Organization, error) {
	if len(history) == 0 || len(history) > MaxStatements {
		return nil, ErrHistory
	}
	o := &Organization{History: history}
	for i, raw := range history {
		s, err := peek(raw)
		if err != nil || s.Use != use {
			return nil, ErrHistory
		}
		key, err := s.Key.Public()
		if err != nil {
			return nil, ErrHistory
		}
		var recovery *ecdsa.PublicKey
		if s.Recovery != nil {
			if recovery, err = s.Recovery.Public(); err != nil {
				return nil, ErrHistory
			}
		}
		previous := ""
		if i == 0 {
			o.ID, o.Key = jose.Thumbprint(key), key
		} else {
			previous = digest(history[i-1])
		}
		if s.Previous != previous {
			return nil, ErrHistory
		}
		keys := map[string]*ecdsa.PublicKey{jose.Thumbprint(o.Key): o.Key}
		byRecovery := false
		if o.Recovery != nil {
			id := jose.Thumbprint(o.Recovery)
			keys[id] = o.Recovery
			byRecovery = signer(raw) == id
		}
		var checked statement
		if s.Organization != o.ID || jose.Verify(raw, keys, &checked) != nil {
			return nil, ErrHistory
		}
		if o.Recovery != nil && !byRecovery && !same(o.Recovery, recovery) {
			return nil, ErrHistory
		}
		o.Key, o.Recovery = key, recovery
	}
	return o, nil
}

// Follows checks that a history continues the one seen before. A thief of an
// old key can sign another continuation, so histories that part ways are
// refused, unless the new one leaves by a statement of the recovery key.
func Follows(seen, history []string) (*Organization, error) {
	now, err := Verify(history)
	if err != nil {
		return nil, err
	}
	before, err := Verify(seen)
	if err != nil {
		return nil, err
	}
	if before.ID != now.ID {
		return nil, ErrOther
	}
	n := 0
	for n < len(seen) && n < len(history) && seen[n] == history[n] {
		n++
	}
	if n == len(seen) {
		return now, nil
	}
	if n == 0 || n == len(history) {
		return nil, ErrOlder
	}
	at, err := Verify(history[:n])
	if err != nil || at.Recovery == nil || signer(history[n]) != jose.Thumbprint(at.Recovery) {
		return nil, ErrOlder
	}
	return now, nil
}
