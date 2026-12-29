package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/singularityos-lab/sinty-identity/jose"
	"github.com/singularityos-lab/sinty-identity/organization"
)

const (
	LevelNone = iota
	LevelPassword
	LevelSecondFactor
	LevelDevice
)

// User is found by name at sign-in and known by ID everywhere else, so a
// person can be renamed and a name can be given to somebody else.
type User struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Password string `json:"password,omitempty"`
	TOTP     string `json:"totp,omitempty"`
	// Backup holds the digests of the codes that stand in for a lost
	// authenticator. Each works once.
	Backup      []string  `json:"backup,omitempty"`
	Mail        string    `json:"mail,omitempty"`
	TOTPStep    int64     `json:"totp_step,omitempty"`
	Failures    int       `json:"failures,omitempty"`
	LockedUntil time.Time `json:"locked_until,omitzero"`
	Admin       bool      `json:"admin,omitempty"`
	// SignedOut ends every browser session that started before it.
	SignedOut time.Time `json:"signed_out,omitzero"`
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

// RetiredKey is a former signing key, published while tokens signed with it
// can still be in use.
type RetiredKey struct {
	Public jose.JWK  `json:"public"`
	Until  time.Time `json:"until"`
}

// Version is the format of the state file. A program never writes a file of
// a later format: it would lose what it does not know.
const Version = 2

type State struct {
	Version    int                `json:"version"`
	SigningKey []byte             `json:"signing_key"`
	Retired    []RetiredKey       `json:"retired_keys,omitempty"`
	History    []string           `json:"history"`
	Users      map[string]*User   `json:"users"`
	Devices    map[string]*Device `json:"devices"`
	Clients    map[string]*Client `json:"clients"`
	Grants     map[string]*Grant  `json:"grants,omitempty"`
	// Known holds the IDs of the people of a lost server, by name, until
	// they are added again.
	Known map[string]string `json:"known_ids,omitempty"`
}

func empty() State {
	return State{Users: map[string]*User{}, Devices: map[string]*Device{}, Clients: map[string]*Client{}, Grants: map[string]*Grant{}}
}

// ByID finds the person a token, a device or a grant is about.
func (st *State) ByID(id string) *User {
	if u := st.Users[id]; u != nil && u.ID == id {
		return u
	}
	for _, u := range st.Users {
		if u.ID == id {
			return u
		}
	}
	return nil
}

// Free tells whether a name can be given. People enrolled before IDs existed
// have their first name as ID, and that name stays theirs.
func (st *State) Free(name string) bool {
	return st.Users[name] == nil && st.ByID(name) == nil
}

// migrate brings a file of an earlier format to this one. It changes nobody's
// ID: whoever had none is known elsewhere by name.
func (st *State) migrate(now time.Time) error {
	for name, u := range st.Users {
		if u.ID == "" {
			u.ID = name
		}
	}
	if len(st.SigningKey) == 0 {
		k, err := jose.NewKey()
		if err != nil {
			return err
		}
		if st.SigningKey, err = k.Marshal(); err != nil {
			return err
		}
	}
	if len(st.History) == 0 {
		k, err := jose.ParseKey(st.SigningKey)
		if err != nil {
			return err
		}
		first, err := organization.Found(k, now)
		if err != nil {
			return err
		}
		st.History = []string{first}
	}
	st.Version = Version
	return nil
}

type Store struct {
	path  string
	mu    sync.Mutex
	state State
	seen  os.FileInfo
}

var (
	ErrNotFound = errors.New("store: not found")
	ErrMissing  = errors.New("store: there is no state file")
	ErrNewer    = errors.New("store: the state file was written by a later version of this program, update it first")
)

// Open reads the state and creates it when this is a new organisation.
func Open(path string) (*Store, error) {
	return open(path, true)
}

// OpenExisting reads the state and never creates it: a server that starts
// with its disk missing must not become another organisation.
func OpenExisting(path string) (*Store, error) {
	return open(path, false)
}

func open(path string, create bool) (*Store, error) {
	s := &Store{path: path, state: empty()}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		if old := s.backups(); len(old) > 0 {
			return nil, fmt.Errorf("%w at %s, but there are backups: copy %s there to go on", ErrMissing, path, old[len(old)-1])
		}
		if !create {
			return nil, fmt.Errorf("%w at %s", ErrMissing, path)
		}
	}
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := s.refresh(); err != nil {
		return nil, err
	}
	if s.state.Version < Version {
		if err := s.state.migrate(time.Now()); err != nil {
			return nil, err
		}
		if err := s.save(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// keepBackups is how many days with changes can be gone back to.
const keepBackups = 14

func (s *Store) backups() []string {
	found, _ := filepath.Glob(s.path + ".backup-*")
	slices.Sort(found)
	return found
}

// backup keeps the file as it was before the first change of the day, and
// before every change of format.
func (s *Store) backup() error {
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var was struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(raw, &was); err != nil {
		return err
	}
	name := s.path + ".backup-" + time.Now().UTC().Format("20060102")
	if was.Version != Version {
		name += fmt.Sprintf("-format%d", was.Version)
	}
	if _, err := os.Stat(name); err == nil {
		return nil
	}
	if err := replaceFile(name, raw); err != nil {
		return err
	}
	old := s.backups()
	for len(old) > keepBackups {
		os.Remove(old[0])
		old = old[1:]
	}
	return nil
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
	next := empty()
	if err := json.Unmarshal(raw, &next); err != nil {
		if old := s.backups(); len(old) > 0 {
			return fmt.Errorf("%s is damaged (%w); the last backup is %s", s.path, err, old[len(old)-1])
		}
		return fmt.Errorf("%s is damaged: %w", s.path, err)
	}
	if next.Version > Version {
		return ErrNewer
	}
	s.state, s.seen = next, now
	return nil
}

func (s *Store) Key() (*jose.Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refresh(); err != nil {
		return nil, err
	}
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
		s.seen = nil
		return err
	}
	if err := s.save(); err != nil {
		s.seen = nil
		return err
	}
	return nil
}

func (s *Store) save() error {
	raw, err := json.MarshalIndent(&s.state, "", "  ")
	if err != nil {
		return err
	}
	if err := s.backup(); err != nil {
		return err
	}
	if err := replaceFile(s.path, raw); err != nil {
		return err
	}
	s.seen, err = os.Stat(s.path)
	return err
}

func replaceFile(path string, raw []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".state-*")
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
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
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

func (s *Store) Path() string {
	return s.path
}
