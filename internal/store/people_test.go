package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/singularityos-lab/sinty-identity/jose"
	"github.com/singularityos-lab/sinty-identity/organization"
)

func fresh(t *testing.T) (*Store, string) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return s, path
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func idOf(s *Store, name string) string {
	id := ""
	s.View(func(st *State) error {
		if u := st.Users[name]; u != nil {
			id = u.ID
		}
		return nil
	})
	return id
}

func history(s *Store) []string {
	var h []string
	s.View(func(st *State) error { h = st.History; return nil })
	return h
}

func TestFirstFormat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	k, _ := jose.NewKey()
	der, _ := k.Marshal()
	old, _ := json.Marshal(map[string]any{"signing_key": der,
		"users":   map[string]any{"anna": map[string]any{"name": "anna", "password": "x"}},
		"devices": map[string]any{"d1": map[string]any{"id": "d1", "user": "anna", "approved": time.Now()}}, "clients": map[string]any{}})
	must(t, os.WriteFile(path, old, 0o600))
	s, err := OpenExisting(path)
	must(t, err)
	if idOf(s, "anna") != "anna" {
		t.Error("a person known elsewhere by name got another ID")
	}
	if now, _ := s.Key(); now.ID != k.ID {
		t.Error("the signing key changed")
	}
	if o, err := organization.Verify(history(s)); err != nil || o.ID != k.ID {
		t.Error("no organisation", err)
	}
	if old := s.backups(); len(old) != 1 || !strings.HasSuffix(old[0], "-format0") {
		t.Error("the old file was not kept", old)
	}
	must(t, s.RenameUser("anna", "anna.rossi"))
	if err := s.AddUser(&User{Name: "anna"}); err == nil {
		t.Error("somebody else took the name that is still the ID of the first anna")
	}
	s.View(func(st *State) error {
		if len(st.TrustedDevices("anna")) != 1 {
			t.Error("the renamed person lost the device")
		}
		return nil
	})
}

func TestNameGivenAgain(t *testing.T) {
	s, _ := fresh(t)
	must(t, s.AddUser(&User{Name: "anna"}))
	first := idOf(s, "anna")
	must(t, s.Update(func(st *State) error {
		st.Devices["d"] = &Device{ID: "d", User: first, Approved: time.Now()}
		st.Grants["g"] = &Grant{User: first}
		return nil
	}))
	must(t, s.RemoveUser("anna"))
	must(t, s.AddUser(&User{Name: "anna"}))
	if idOf(s, "anna") == first {
		t.Error("the new anna is the old one")
	}
	s.View(func(st *State) error {
		if len(st.Devices) != 0 || len(st.Grants) != 0 {
			t.Error("something still acts for the person who left")
		}
		return nil
	})
}

func TestMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if _, err := OpenExisting(path); !errors.Is(err, ErrMissing) {
		t.Error("a server without its disk started", err)
	}
	s, err := Open(path)
	must(t, err)
	must(t, s.AddUser(&User{Name: "anna"}))
	must(t, os.Remove(path))
	if _, err := Open(path); !errors.Is(err, ErrMissing) {
		t.Error("a lost file was replaced by a new organisation", err)
	}
	must(t, os.Rename(s.backups()[0], path))
	_, err = Open(path)
	must(t, err)
}

func TestDamagedAndNewer(t *testing.T) {
	s, path := fresh(t)
	must(t, s.AddUser(&User{Name: "anna"}))
	good, _ := os.ReadFile(path)
	for name, bad := range map[string][]byte{"empty": {}, "zeros": make([]byte, 4096), "half": good[:len(good)/2]} {
		must(t, os.WriteFile(path, bad, 0o600))
		if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "backup") {
			t.Error(name, err)
		}
		if now, _ := os.ReadFile(path); len(now) != len(bad) {
			t.Error(name, "was written over")
		}
	}
	newer := strings.Replace(string(good), `"version": 2`, `"version": 3`, 1)
	must(t, os.WriteFile(path, []byte(newer), 0o600))
	if _, err := Open(path); !errors.Is(err, ErrNewer) {
		t.Error("a file of a later format was opened", err)
	}
}

func TestFailedChangeLeavesNothing(t *testing.T) {
	s, _ := fresh(t)
	s.Update(func(st *State) error {
		st.Users["ghost"] = &User{ID: "x", Name: "ghost"}
		return errors.New("no")
	})
	if idOf(s, "ghost") != "" {
		t.Error("a refused change stayed in memory")
	}
}

func TestRotation(t *testing.T) {
	s, _ := fresh(t)
	before := history(s)
	old, _ := s.Key()
	must(t, s.RotateKey(false, time.Now()))
	if _, err := organization.Follows(before, history(s)); err != nil {
		t.Error(err)
	}
	s.View(func(st *State) error {
		if len(st.Retired) != 1 || st.Retired[0].Public.Kid != old.ID {
			t.Error("tokens in use stopped working")
		}
		return nil
	})
	must(t, s.RotateKey(true, time.Now()))
	s.View(func(st *State) error {
		if len(st.Retired) != 0 {
			t.Error("a stolen key is still accepted")
		}
		return nil
	})
}

func TestLostServer(t *testing.T) {
	s, _ := fresh(t)
	must(t, s.AddUser(&User{Name: "anna"}))
	r, err := s.NewRecovery(nil, time.Now())
	must(t, err)
	if _, err := s.NewRecovery(nil, time.Now()); err == nil {
		t.Error("whoever holds the server replaced the recovery key")
	}
	must(t, s.RotateKey(false, time.Now()))
	seen := history(s)
	raw, _ := json.Marshal(r)
	r, err = ReadRecovery(raw)
	must(t, err)

	again, _ := fresh(t)
	must(t, again.Restore(r, time.Now()))
	if _, err := organization.Follows(seen, history(again)); err != nil {
		t.Error("services refuse the rebuilt server", err)
	}
	must(t, again.AddUser(&User{Name: "anna"}))
	must(t, again.AddUser(&User{Name: "bruno"}))
	if idOf(again, "anna") != idOf(s, "anna") {
		t.Error("anna came back as somebody else")
	}
	k, _ := again.Key()
	if o, _ := organization.Verify(history(again)); jose.Thumbprint(o.Key) != k.ID {
		t.Error("the history does not end with the key in use")
	}
	busy, _ := fresh(t)
	must(t, busy.AddUser(&User{Name: "carlo"}))
	if busy.Restore(r, time.Now()) == nil {
		t.Error("another organisation was replaced")
	}
	second, err := s.NewRecovery(r, time.Now())
	must(t, err)
	if string(second.Key) == string(r.Key) {
		t.Error("same recovery key")
	}
}
