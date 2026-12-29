package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/singularityos-lab/sinty-identity/jose"
)

const (
	LevelNone = iota
	LevelPassword
	LevelSecondFactor
	LevelDevice
)

type User struct {
	Name        string    `json:"name"`
	Password    string    `json:"password,omitempty"`
	TOTP        string    `json:"totp,omitempty"`
	TOTPStep    int64     `json:"totp_step,omitempty"`
	Failures    int       `json:"failures,omitempty"`
	LockedUntil time.Time `json:"locked_until,omitzero"`
	Admin       bool      `json:"admin,omitempty"`
}

type Device struct {
	ID         string    `json:"id"`
	User       string    `json:"user"`
	Name       string    `json:"name"`
	Kind       string    `json:"kind"`
	Public     jose.JWK  `json:"public"`
	Approved   time.Time `json:"approved,omitzero"`
	ApprovedBy string    `json:"approved_by,omitempty"`
	Revoked    time.Time `json:"revoked,omitzero"`
}

func (d *Device) Trusted() bool {
	return !d.Approved.IsZero() && d.Revoked.IsZero()
}

type Client struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Secret    string   `json:"secret,omitempty"`
	Redirects []string `json:"redirects"`
	MinLevel  int      `json:"min_level"`
	Offline   bool     `json:"offline,omitempty"`
	// External marks an application of another organisation, known by the
	// address of its own description and allowed by an administrator.
	External  bool      `json:"external,omitempty"`
	Allowed   time.Time `json:"allowed,omitzero"`
	AllowedBy string    `json:"allowed_by,omitempty"`
}

type Grant struct {
	Family   string    `json:"family"`
	User     string    `json:"user"`
	Client   string    `json:"client"`
	Level    int       `json:"level"`
	AuthTime time.Time `json:"auth_time"`
	Started  time.Time `json:"started"`
	Expires  time.Time `json:"expires"`
	Rotated  bool      `json:"rotated,omitempty"`
}

type State struct {
	SigningKey []byte             `json:"signing_key"`
	Users      map[string]*User   `json:"users"`
	Devices    map[string]*Device `json:"devices"`
	Clients    map[string]*Client `json:"clients"`
	Grants     map[string]*Grant  `json:"grants,omitempty"`
}

type Store struct {
	path  string
	mu    sync.Mutex
	state State
	seen  os.FileInfo
}

var ErrNotFound = errors.New("store: not found")

func Open(path string) (*Store, error) {
	s := &Store{path: path, state: State{Users: map[string]*User{}, Devices: map[string]*Device{}, Clients: map[string]*Client{}, Grants: map[string]*Grant{}}}
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := s.refresh(); err != nil {
		return nil, err
	}
	if len(s.state.SigningKey) == 0 {
		k, err := jose.NewKey()
		if err != nil {
			return nil, err
		}
		if s.state.SigningKey, err = k.Marshal(); err != nil {
			return nil, err
		}
		if err := s.save(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// lock keeps the server and the command line from writing at the same time.
func (s *Store) lock() (func(), error) {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(s.path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

// refresh reads the file again when another process replaced it.
func (s *Store) refresh() error {
	now, err := os.Stat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if s.seen != nil && os.SameFile(s.seen, now) && s.seen.ModTime().Equal(now.ModTime()) && s.seen.Size() == now.Size() {
		return nil
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}
	next := State{Users: map[string]*User{}, Devices: map[string]*Device{}, Clients: map[string]*Client{}, Grants: map[string]*Grant{}}
	if err := json.Unmarshal(raw, &next); err != nil {
		return err
	}
	s.state, s.seen = next, now
	return nil
}

func (s *Store) Key() (*jose.Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return jose.ParseKey(s.state.SigningKey)
}

func (s *Store) View(fn func(*State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refresh(); err != nil {
		return err
	}
	return fn(&s.state)
}

func (s *Store) Update(fn func(*State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.refresh(); err != nil {
		return err
	}
	if err := fn(&s.state); err != nil {
		return err
	}
	return s.save()
}

func (s *Store) save() error {
	raw, err := json.MarshalIndent(&s.state, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".state-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), s.path); err != nil {
		return err
	}
	s.seen, err = os.Stat(s.path)
	return err
}

func (st *State) TrustedDevices(user string) []*Device {
	var out []*Device
	for _, d := range st.Devices {
		if d.User == user && d.Trusted() {
			out = append(out, d)
		}
	}
	return out
}
