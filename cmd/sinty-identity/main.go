package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/singularityos-lab/libsingularity/src/system/core/go/busname"

	"github.com/singularityos-lab/sinty-identity/device"
	"github.com/singularityos-lab/sinty-identity/device/keyd"
	"github.com/singularityos-lab/sinty-identity/internal/provider"
	"github.com/singularityos-lab/sinty-identity/internal/secret"
	"github.com/singularityos-lab/sinty-identity/internal/session"
	"github.com/singularityos-lab/sinty-identity/internal/store"
	"github.com/singularityos-lab/sinty-identity/jose"
	"github.com/singularityos-lab/sinty-identity/organization"
)

const defaultState = "/var/lib/sinty-identity/state.json"

func usage() {
	fmt.Fprint(os.Stderr, `usage:
  sinty-identity serve -issuer URL [-listen ADDR] [-state FILE] [-ui DIR] [-cert FILE -key FILE] [-former-issuer URL]
                       [-mailer PROGRAM -mail-from ADDRESS]  people create their own account
                       [-closed]                no new accounts for now
  sinty-identity user add NAME [-totp] [-admin]  password is read from standard input
  sinty-identity user admin NAME [-off]         an administrator allows applications for everyone
  sinty-identity user totp NAME                 prints a new authenticator seed
  sinty-identity user mail NAME ADDRESS         where codes and notices go
  sinty-identity user password NAME             a new password, read from standard input
  sinty-identity user rename NAME NEWNAME
  sinty-identity user remove NAME
  sinty-identity organization show
  sinty-identity key rotate [-stolen]           a new signing key for the same organisation
  sinty-identity recovery create [OLDFILE]      prints the recovery file, to keep away from the server
  sinty-identity recovery restore FILE          become the same organisation again on a new server
  sinty-identity client add ID -name NAME -redirect URL [-redirect URL] [-min-level 1|2|3] [-confidential]
  sinty-identity client allow ADDRESS           let everyone sign in to an application of another organisation
  sinty-identity client list
  sinty-identity client remove ID
  sinty-identity device list [USER]
  sinty-identity device revoke ID
  sinty-identity agent enroll -issuer URL -key FILE -user NAME -name NAME [-kind device|key]
  sinty-identity agent requests -issuer URL -key FILE
  sinty-identity agent approve -issuer URL -key FILE ID [NUMBER]
  sinty-identity agent deny -issuer URL -key FILE ID
  sinty-identity agent session                  desktop agent with the key kept by sinty-keyd
`)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "user":
		err = user(os.Args[2:])
	case "client":
		err = client(os.Args[2:])
	case "device":
		err = devices(os.Args[2:])
	case "key", "recovery", "organization":
		err = organizationCommand(os.Args[1:])
	case "agent":
		err = agent(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sinty-identity:", err)
		os.Exit(1)
	}
}

// parse reads the flags wherever they are: the flag package stops at the
// first name, and a -state after it would be ignored in silence.
func parse(fs *flag.FlagSet, args []string) {
	names := []string{"--"}
	for {
		fs.Parse(args)
		if fs.NArg() == 0 {
			break
		}
		names = append(names, fs.Arg(0))
		args = fs.Args()[1:]
	}
	fs.Parse(names)
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	issuer := fs.String("issuer", "", "public address of this provider")
	listen := fs.String("listen", ":8443", "address to listen on")
	state := fs.String("state", defaultState, "state file")
	ui := fs.String("ui", "/usr/share/sintyui", "sintyui directory")
	cert := fs.String("cert", "", "TLS certificate")
	key := fs.String("key", "", "TLS key")
	mailer := fs.String("mailer", "", "sendmail program; with it people can create their own account here")
	from := fs.String("mail-from", "", "sender of the mail")
	closed := fs.Bool("closed", false, "with -mailer, take no new accounts; people can still get back into theirs")
	header := fs.String("address-header", "", "header with the visitor's address, set by a proxy on this machine")
	var services list
	var former list
	fs.Var(&former, "former-issuer", "address this provider had before and still answers at")
	fs.Var(&services, "service", "NAME=URL of a service of the organisation, shown to devices")
	parse(fs, args)
	if *issuer == "" {
		return errors.New("-issuer is required")
	}
	if !issuerAllowed(*issuer) {
		return errors.New("the issuer must be https outside of a local test")
	}
	st, err := store.OpenExisting(*state)
	if errors.Is(err, store.ErrMissing) {
		return fmt.Errorf("%w; for a new organisation add its first person with: sinty-identity user add NAME -admin", err)
	}
	if err != nil {
		return err
	}
	p, err := provider.New(*issuer, st, *ui)
	if err != nil {
		return err
	}
	for _, old := range former {
		if !issuerAllowed(old) {
			return fmt.Errorf("-former-issuer %s must be https outside of a local test", old)
		}
		p.Former = append(p.Former, strings.TrimRight(old, "/"))
	}
	p.AddressHeader = *header
	if *mailer != "" {
		if !strings.Contains(*from, "@") {
			return errors.New("-mailer needs -mail-from")
		}
		p.Mail = provider.Mailer(*mailer, *from)
	}
	p.Closed = *closed
	p.Services = map[string]string{}
	for _, sv := range services {
		name, u, ok := strings.Cut(sv, "=")
		if !ok || !validName(name) || !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://127.0.0.1") && !strings.HasPrefix(u, "http://localhost") {
			return fmt.Errorf("-service %s: expected NAME=https://address", sv)
		}
		p.Services[name] = strings.TrimRight(u, "/")
	}
	srv := &http.Server{Addr: *listen, Handler: p.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(shut)
	}()
	if *cert != "" {
		err = srv.ListenAndServeTLS(*cert, *key)
	} else {
		err = srv.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func issuerAllowed(u string) bool {
	return strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://localhost") || strings.HasPrefix(u, "http://127.0.0.1")
}

func open(path string) (*store.Store, error) {
	if path == "" {
		path = defaultState
	}
	return store.Open(path)
}

func stateFlag(fs *flag.FlagSet) *string {
	return fs.String("state", os.Getenv("SINTY_IDENTITY_STATE"), "state file")
}

func validName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

func user(args []string) error {
	if len(args) < 2 {
		usage()
	}
	fs := flag.NewFlagSet("user", flag.ExitOnError)
	state := stateFlag(fs)
	withTOTP := fs.Bool("totp", false, "also create an authenticator seed")
	admin := fs.Bool("admin", false, "may allow applications for everyone")
	off := fs.Bool("off", false, "no longer an administrator")
	id := fs.String("id", "", "give back the ID the person had on a lost server")
	verb, name := args[0], args[1]
	parse(fs, args[2:])
	if !validName(name) {
		return fmt.Errorf("invalid user name %q", name)
	}
	st, err := open(*state)
	if err != nil {
		return err
	}
	switch verb {
	case "add":
		if *id != "" && !validName(*id) {
			return fmt.Errorf("invalid ID %q", *id)
		}
		hash, err := readPassword()
		if err != nil {
			return err
		}
		seed := ""
		if *withTOTP {
			seed = secret.NewTOTP()
		}
		err = st.AddUser(&store.User{ID: *id, Name: name, Password: hash, TOTP: seed, Admin: *admin})
		if err == nil && seed != "" {
			fmt.Println(seed)
		}
		return err
	case "password":
		hash, err := readPassword()
		if err != nil {
			return err
		}
		return st.SetPassword(name, hash, time.Now())
	case "rename":
		if fs.NArg() != 1 || !validName(fs.Arg(0)) {
			return errors.New("give the new name")
		}
		return st.RenameUser(name, fs.Arg(0))
	case "remove":
		return st.RemoveUser(name)
	case "admin":
		return st.Update(func(s *store.State) error {
			u := s.Users[name]
			if u == nil {
				return store.ErrNotFound
			}
			u.Admin = !*off
			return nil
		})
	case "mail":
		if fs.NArg() != 1 || !strings.Contains(fs.Arg(0), "@") {
			return errors.New("give the mail address")
		}
		return st.Update(func(s *store.State) error {
			u := s.Users[name]
			if u == nil {
				return store.ErrNotFound
			}
			if other := s.ByMail(fs.Arg(0)); other != nil && other != u {
				return store.ErrTaken
			}
			u.Mail = strings.ToLower(fs.Arg(0))
			return nil
		})
	case "totp":
		seed := secret.NewTOTP()
		err := st.Update(func(s *store.State) error {
			u := s.Users[name]
			if u == nil {
				return store.ErrNotFound
			}
			u.TOTP, u.TOTPStep = seed, 0
			return nil
		})
		if err == nil {
			fmt.Println(seed)
		}
		return err
	}
	usage()
	return nil
}

func readPassword() (string, error) {
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", errors.New("no password on standard input")
	}
	password := strings.TrimRight(line, "\r\n")
	if len(password) < 8 {
		return "", errors.New("the password needs at least 8 characters")
	}
	return secret.HashPassword(password)
}

func organizationCommand(args []string) error {
	fs := flag.NewFlagSet(args[0], flag.ExitOnError)
	state := stateFlag(fs)
	stolen := fs.Bool("stolen", false, "stop accepting the old key at once")
	if len(args) < 2 {
		usage()
	}
	parse(fs, args[2:])
	if args[0] == "recovery" && args[1] == "restore" {
		return restore(*state, fs.Args())
	}
	st, err := open(*state)
	if err != nil {
		return err
	}
	switch args[0] + " " + args[1] {
	case "organization show":
		return st.View(func(s *store.State) error {
			o, err := organization.Verify(s.History)
			if err != nil {
				return err
			}
			kept := "no recovery key: make one with recovery create"
			if o.Recovery != nil {
				kept = "recovery key " + jose.Thumbprint(o.Recovery)
			}
			fmt.Printf("organization %s\nsigning key %s, number %d\n%s\n", o.ID, jose.Thumbprint(o.Key), len(o.History), kept)
			return nil
		})
	case "key rotate":
		return st.RotateKey(*stolen, time.Now())
	case "recovery create":
		var previous *store.Recovery
		if fs.NArg() == 1 {
			if previous, err = recoveryFile(fs.Arg(0)); err != nil {
				return err
			}
		}
		r, err := st.NewRecovery(previous, time.Now())
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(r)
	}
	usage()
	return nil
}

func recoveryFile(path string) (*store.Recovery, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return store.ReadRecovery(raw)
}

func restore(state string, args []string) error {
	if len(args) != 1 {
		usage()
	}
	r, err := recoveryFile(args[0])
	if err != nil {
		return err
	}
	st, err := open(state)
	if err != nil {
		return err
	}
	return st.Restore(r, time.Now())
}

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func client(args []string) error {
	if len(args) >= 1 && args[0] != "add" {
		return manageClients(args)
	}
	if len(args) < 2 {
		usage()
	}
	id := args[1]
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	state := stateFlag(fs)
	name := fs.String("name", "", "name shown on the sign-in page and on devices")
	level := fs.Int("min-level", store.LevelSecondFactor, "weakest sign-in accepted")
	confidential := fs.Bool("confidential", false, "issue a client secret")
	offline := fs.Bool("offline", false, "let the client keep the user signed in with refresh tokens")
	var redirects list
	fs.Var(&redirects, "redirect", "allowed redirect address")
	parse(fs, args[2:])
	if !validName(id) || *name == "" || len(redirects) == 0 || *level < store.LevelPassword || *level > store.LevelDevice {
		return errors.New("a client needs an id, a name, a redirect address and a level from 1 to 3")
	}
	for _, r := range redirects {
		if !strings.HasPrefix(r, "https://") && !strings.HasPrefix(r, "http://127.0.0.1") && !strings.HasPrefix(r, "http://localhost") {
			return fmt.Errorf("redirect %s must be https", r)
		}
	}
	st, err := open(*state)
	if err != nil {
		return err
	}
	value, hash := "", ""
	if *confidential {
		value = secret.Token(32)
		if hash, err = secret.HashPassword(value); err != nil {
			return err
		}
	}
	err = st.Update(func(s *store.State) error {
		s.Clients[id] = &store.Client{ID: id, Name: *name, Secret: hash, Redirects: redirects, MinLevel: *level, Offline: *offline}
		return nil
	})
	if err == nil && value != "" {
		fmt.Println(value)
	}
	return err
}

func manageClients(args []string) error {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	state := stateFlag(fs)
	parse(fs, args[1:])
	st, err := open(*state)
	if err != nil {
		return err
	}
	switch {
	case args[0] == "list" && fs.NArg() == 0:
		var out []store.Client
		st.View(func(s *store.State) error {
			for _, c := range s.Clients {
				shown := *c
				shown.Secret = ""
				out = append(out, shown)
			}
			return nil
		})
		slices.SortFunc(out, func(a, b store.Client) int { return strings.Compare(a.ID, b.ID) })
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	case args[0] == "allow" && fs.NArg() == 1:
		c, err := provider.Describe(context.Background(), fs.Arg(0), false)
		if err != nil {
			return err
		}
		if err := provider.Allow(st, c, "command line", time.Now()); err != nil {
			return err
		}
		fmt.Printf("%s: %s\n", c.ID, c.Name)
		return nil
	case args[0] == "remove" && fs.NArg() == 1:
		return st.Update(func(s *store.State) error {
			if s.Clients[fs.Arg(0)] == nil {
				return store.ErrNotFound
			}
			delete(s.Clients, fs.Arg(0))
			return nil
		})
	}
	usage()
	return nil
}

func devices(args []string) error {
	if len(args) < 1 {
		usage()
	}
	fs := flag.NewFlagSet("device", flag.ExitOnError)
	state := stateFlag(fs)
	verb := args[0]
	parse(fs, args[1:])
	st, err := open(*state)
	if err != nil {
		return err
	}
	switch verb {
	case "list":
		var out []store.Device
		st.View(func(s *store.State) error {
			for _, d := range s.Devices {
				shown := *d
				if u := s.ByID(d.User); u != nil {
					shown.User = u.Name
				}
				if fs.NArg() == 0 || shown.User == fs.Arg(0) {
					out = append(out, shown)
				}
			}
			return nil
		})
		slices.SortFunc(out, func(a, b store.Device) int { return strings.Compare(a.User+a.Name, b.User+b.Name) })
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	case "revoke":
		if fs.NArg() != 1 {
			usage()
		}
		return provider.Revoke(st, "", fs.Arg(0), time.Now())
	}
	usage()
	return nil
}

func agent(args []string) error {
	if len(args) < 1 {
		usage()
	}
	if args[0] == "session" {
		return agentSession()
	}
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	issuer := fs.String("issuer", "", "identity provider")
	keyPath := fs.String("key", "", "device key file")
	userName := fs.String("user", "", "user name")
	name := fs.String("name", "", "device name")
	kind := fs.String("kind", "device", "device or key")
	verb := args[0]
	parse(fs, args[1:])
	if *issuer == "" || *keyPath == "" {
		return errors.New("-issuer and -key are required")
	}
	k, err := device.LoadSoftwareKey(*keyPath)
	if err != nil {
		return err
	}
	c := &device.Client{Issuer: strings.TrimRight(*issuer, "/"), Signer: k}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	switch verb {
	case "enroll":
		id, err := c.Enroll(ctx, *userName, *name, *kind)
		if err != nil {
			return err
		}
		fmt.Printf("enrollment %s for device %s: approve it from a device you already trust\n", id, device.ID(k))
		return nil
	case "requests":
		reqs, err := c.Pending(ctx)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(reqs)
	case "approve", "deny":
		if fs.NArg() < 1 {
			usage()
		}
		reqs, err := c.Pending(ctx)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(reqs, func(r device.Request) bool { return r.ID == fs.Arg(0) })
		if i < 0 {
			return errors.New("no such request")
		}
		if verb == "approve" && reqs[i].Kind == "login" && fs.NArg() < 2 {
			return errors.New("type the number shown on the sign-in page")
		}
		return c.Answer(ctx, reqs[i], fs.Arg(1), verb == "approve")
	}
	usage()
	return nil
}

func agentSession() error {
	bus, err := dbus.ConnectSessionBus()
	if err != nil {
		return err
	}
	system, err := dbus.ConnectSystemBus()
	if err != nil {
		return err
	}
	key, err := keyd.Open(system)
	if err != nil {
		return fmt.Errorf("device key: %w", err)
	}
	name, _ := os.Hostname()
	accounts := &session.BusAccounts{Conn: bus}
	a := &session.Agent{Accounts: accounts, Signer: key, Name: name, Wait: 25 * time.Second}
	if err := session.Export(bus, a, key.Hardware); err != nil {
		return err
	}
	if err := busname.Own(context.Background(), bus, session.Name); err != nil {
		return fmt.Errorf("cannot own %s: %v", session.Name, err)
	}
	wake, err := accounts.Watch()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	a.Run(ctx, 30*time.Second, wake)
	return nil
}
