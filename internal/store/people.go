package store

import (
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/singularityos-lab/sinty-identity/jose"
	"github.com/singularityos-lab/sinty-identity/organization"
)

// ErrTaken is a name or a mail address that somebody else has.
var ErrTaken = errors.New("already taken")

// NewUserID makes the ID a person keeps for good.
func NewUserID() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return "u" + hex.EncodeToString(b)
}

func (s *Store) AddUser(u *User) error {
	return s.Update(func(st *State) error {
		if !st.Free(u.Name) {
			return fmt.Errorf("%w: %s", ErrTaken, u.Name)
		}
		if u.Mail != "" && st.ByMail(u.Mail) != nil {
			return fmt.Errorf("%w: %s", ErrTaken, u.Mail)
		}
		if u.ID == "" && st.Known[u.Name] != "" && st.ByID(st.Known[u.Name]) == nil {
			u.ID = st.Known[u.Name]
			delete(st.Known, u.Name)
		}
		if u.ID == "" {
			u.ID = NewUserID()
		}
		if st.ByID(u.ID) != nil {
			return fmt.Errorf("the ID %s is taken", u.ID)
		}
		st.Users[u.Name] = u
		return nil
	})
}

// RenameUser changes how a person signs in and nothing else.
func (s *Store) RenameUser(from, to string) error {
	return s.Update(func(st *State) error {
		u := st.Users[from]
		if u == nil {
			return ErrNotFound
		}
		if other := st.ByID(to); st.Users[to] != nil || other != nil && other != u {
			return fmt.Errorf("the name %s is taken", to)
		}
		delete(st.Users, from)
		u.Name = to
		st.Users[to] = u
		return nil
	})
}

// RemoveUser also removes what acts for the person: devices and sign-ins.
func (s *Store) RemoveUser(name string) error {
	return s.Update(func(st *State) error {
		u := st.Users[name]
		if u == nil {
			return ErrNotFound
		}
		for id, d := range st.Devices {
			if d.User == u.ID {
				delete(st.Devices, id)
			}
		}
		st.DropGrants(u.ID)
		delete(st.Users, name)
		return nil
	})
}

func (s *Store) SetPassword(name, hash string, now time.Time) error {
	return s.Update(func(st *State) error {
		u := st.Users[name]
		if u == nil {
			return ErrNotFound
		}
		u.Password, u.Failures, u.LockedUntil = hash, 0, time.Time{}
		u.SignedOut = now
		st.DropGrants(u.ID)
		return nil
	})
}

// ByMail finds the person who confirmed a mail address.
func (st *State) ByMail(mail string) *User {
	for _, u := range st.Users {
		if u.Mail != "" && u.Mail == mail {
			return u
		}
	}
	return nil
}

// DropGrants ends the sign-ins that applications keep for a person.
func (st *State) DropGrants(user string) {
	for k, g := range st.Grants {
		if g.User == user {
			delete(st.Grants, k)
		}
	}
}

// retireFor is how long a former key is still published.
const retireFor = 24 * time.Hour

func (st *State) replaceKey(signer, next *jose.Key, recovery *ecdsa.PublicKey, now time.Time) error {
	history, err := organization.Next(st.History, signer, next.JWK(), recovery, now)
	if err != nil {
		return err
	}
	der, err := next.Marshal()
	if err != nil {
		return err
	}
	if old, err := jose.ParseKey(st.SigningKey); err == nil && old.ID != next.ID {
		st.Retired = append(st.Retired, RetiredKey{Public: old.JWK(), Until: now.Add(retireFor)})
	}
	kept := st.Retired[:0]
	for _, k := range st.Retired {
		if now.Before(k.Until) {
			kept = append(kept, k)
		}
	}
	st.Retired, st.SigningKey, st.History = kept, der, history
	return nil
}

// RotateKey replaces the signing key and keeps the organisation. A stolen key
// is dropped at once, and the tokens signed with it stop working.
func (s *Store) RotateKey(stolen bool, now time.Time) error {
	next, err := jose.NewKey()
	if err != nil {
		return err
	}
	return s.Update(func(st *State) error {
		old, err := jose.ParseKey(st.SigningKey)
		if err != nil {
			return err
		}
		if err := st.replaceKey(old, next, nil, now); err != nil {
			return err
		}
		if stolen {
			st.Retired = nil
		}
		return nil
	})
}

// Recovery is what an organisation keeps offline to come back after it lost
// its server or its signing key was stolen.
type Recovery struct {
	Key     []byte            `json:"key"`
	History []string          `json:"history"`
	Users   map[string]string `json:"users"`
}

func (st *State) userIDs() map[string]string {
	out := map[string]string{}
	for name, u := range st.Users {
		out[name] = u.ID
	}
	return out
}

// NewRecovery makes the recovery key. previous is the one in force, needed to
// replace it.
func (s *Store) NewRecovery(previous *Recovery, now time.Time) (*Recovery, error) {
	k, err := jose.NewKey()
	if err != nil {
		return nil, err
	}
	out := &Recovery{}
	if out.Key, err = k.Marshal(); err != nil {
		return nil, err
	}
	err = s.Update(func(st *State) error {
		signing, err := jose.ParseKey(st.SigningKey)
		if err != nil {
			return err
		}
		o, err := organization.Verify(st.History)
		if err != nil {
			return err
		}
		signer := signing
		if o.Recovery != nil {
			if previous == nil {
				return errors.New("there is a recovery key already; give it to replace it")
			}
			if signer, err = jose.ParseKey(previous.Key); err != nil {
				return err
			}
		}
		if st.History, err = organization.Next(st.History, signer, signing.JWK(), &k.Private.PublicKey, now); err != nil {
			return err
		}
		out.History, out.Users = st.History, st.userIDs()
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func ReadRecovery(raw []byte) (*Recovery, error) {
	var r Recovery
	if err := json.Unmarshal(raw, &r); err != nil || len(r.Key) == 0 {
		return nil, errors.New("this is not a recovery file")
	}
	if _, err := organization.Verify(r.History); err != nil {
		return nil, err
	}
	return &r, nil
}

// Restore gives a new or older state the identity in the recovery file, with
// a new signing key. People listed in the file get their IDs back when they
// are added again with the same name.
func (s *Store) Restore(r *Recovery, now time.Time) error {
	signer, err := jose.ParseKey(r.Key)
	if err != nil {
		return err
	}
	next, err := jose.NewKey()
	if err != nil {
		return err
	}
	return s.Update(func(st *State) error {
		same := false
		if len(st.History) > 0 && len(r.History) > 0 && st.History[0] == r.History[0] {
			same = true
		}
		if !same {
			if len(st.Users) > 0 {
				return errors.New("this server already is another organisation with people in it")
			}
			st.History, st.Retired, st.Grants = r.History, nil, map[string]*Grant{}
			st.SigningKey = nil
		} else if len(r.History) > len(st.History) {
			st.History = r.History
		}
		st.Known = r.Users
		if err := st.replaceKey(signer, next, nil, now); err != nil {
			return err
		}
		st.Retired = nil
		return nil
	})
}
