package organization

import (
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/singularityos-lab/sinty-identity/jose"
)

var at = time.Unix(1800000000, 0)

func key(t *testing.T) *jose.Key {
	k, err := jose.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func next(t *testing.T, history []string, signer, k *jose.Key, recovery *ecdsa.PublicKey) []string {
	out, err := Next(history, signer, k.JWK(), recovery, at)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func want(t *testing.T, name string, got, wanted error) {
	t.Helper()
	if !errors.Is(got, wanted) {
		t.Errorf("%s: %v, wanted %v", name, got, wanted)
	}
}

func TestHistory(t *testing.T) {
	a, b, c, safe, thief, other := key(t), key(t), key(t), key(t), key(t), key(t)
	first, _ := Found(a, at)
	born := []string{first}
	guarded := next(t, born, a, a, &safe.Private.PublicKey)
	rotated := next(t, guarded, a, b, nil)
	later := next(t, rotated, b, c, nil)
	o, err := Verify(later)
	if err != nil || o.ID != a.ID || !o.Key.Equal(&c.Private.PublicKey) || !o.Recovery.Equal(&safe.Private.PublicKey) {
		t.Fatal(o, err)
	}
	for i := 1; i <= len(later); i++ {
		_, err := Follows(later[:i], later)
		want(t, "continues", err, nil)
	}
	_, err = Follows(later, rotated)
	want(t, "rolled back", err, ErrOlder)

	stolen := next(t, guarded, a, thief, nil)
	_, err = Follows(rotated, stolen)
	want(t, "thief of an old key", err, ErrOlder)
	back := next(t, guarded, safe, c, nil)
	_, err = Follows(stolen, back)
	want(t, "recovery after a theft", err, nil)
	_, err = Follows(back, stolen)
	want(t, "thief after the recovery", err, ErrOlder)

	if _, err := Next(guarded, a, a.JWK(), &thief.Private.PublicKey, at); err == nil {
		t.Error("a stolen signing key replaced the recovery key")
	}
	if _, err := Next(guarded, thief, thief.JWK(), nil, at); err == nil {
		t.Error("a stranger added a key")
	}
	foreign, _ := Found(other, at)
	_, err = Follows(later, []string{foreign})
	want(t, "another organisation", err, ErrOther)
	_, err = Verify([]string{first, foreign})
	want(t, "mixed histories", err, ErrHistory)
	_, err = Verify([]string{later[0], later[2]})
	want(t, "missing statement", err, ErrHistory)
	_, err = Verify(nil)
	want(t, "empty", err, ErrHistory)
	token, _ := jose.Sign(a, map[string]any{"org": a.ID, "key": a.JWK()})
	_, err = Verify([]string{token})
	want(t, "a token is not a statement", err, ErrHistory)
}

// TestVectors writes the histories other implementations are tested with.
func TestVectors(t *testing.T) {
	path := os.Getenv("VECTORS")
	if path == "" {
		t.Skip("VECTORS is not set")
	}
	a, b, c, safe, thief, other := key(t), key(t), key(t), key(t), key(t), key(t)
	first, _ := Found(a, at)
	guarded := next(t, []string{first}, a, a, &safe.Private.PublicKey)
	rotated := next(t, guarded, a, b, nil)
	foreign, _ := Found(other, at)
	raw, _ := json.MarshalIndent(map[string]any{
		"id": a.ID, "first": []string{first}, "guarded": guarded, "rotated": rotated,
		"later": next(t, rotated, b, c, nil), "stolen": next(t, guarded, a, thief, nil),
		"recovered": next(t, guarded, safe, c, nil), "foreign": []string{foreign},
		"missing": []string{first, rotated[2]}, "mixed": []string{first, foreign},
	}, "", " ")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}
