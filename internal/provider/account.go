package provider

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"math/big"
	"net/http"
	"net/mail"
	"net/url"
	"os/exec"
	"slices"
	"strings"
	"time"

	"rsc.io/qr"

	"github.com/singularityos-lab/sinty-identity/internal/secret"
	"github.com/singularityos-lab/sinty-identity/internal/store"
)

// People can create their own account when the server can send mail. An
// account has a password, an authenticator, a confirmed mail address and
// backup codes. Whoever loses one gets back in with two of the others, so
// no single loss locks a person out and no single theft lets a thief in.

const (
	requestTTL  = 30 * time.Minute
	maxRequests = 20000
	maxTries    = 5
	mailsAnHour = 5
	minPassword = 10
	backupCodes = 8
)

//go:embed account.html
var accountHTML string

//go:embed account.js
var accountJS []byte

var accountTemplate = template.Must(template.New("account").Parse(accountHTML))

// request is somebody creating an account or getting back into one.
type request struct {
	name    string
	mail    string
	user    string
	digits  string
	tries   int
	proven  bool
	seed    string
	created time.Time
}

// Names that people would take for the organisation itself.
var takenNames = []string{"admin", "administrator", "root", "support", "help", "security", "abuse", "postmaster", "webmaster", "hostmaster", "sinty", "system", "staff", "team", "info", "noreply"}

func (p *Provider) accountRoutes(mux *http.ServeMux) {
	if p.Mail == nil {
		return
	}
	mux.HandleFunc("GET /account/new", p.accountPage("new"))
	mux.HandleFunc("GET /account/recover", p.accountPage("recover"))
	mux.HandleFunc("GET /account.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Write(accountJS)
	})
	mux.HandleFunc("POST /account/new", p.accountStart)
	mux.HandleFunc("POST /account/recover", p.recoverStart)
	mux.HandleFunc("POST /account/confirm", p.accountConfirm)
	mux.HandleFunc("POST /account/finish", p.accountFinish)
	mux.HandleFunc("POST /account/recover/finish", p.recoverFinish)
}

func (p *Provider) accountPage(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("flow")
		if p.takeFlow(id) == nil {
			id = ""
		}
		pageHeaders(w)
		closed := kind == "new" && p.Closed
		if closed {
			w.WriteHeader(http.StatusForbidden)
		}
		accountTemplate.Execute(w, map[string]any{"Closed": closed, "Flow": id, "Kind": kind, "New": kind == "new", "Organization": hostOf(p.Issuer)})
	}
}

func (p *Provider) forgetRequests(now time.Time) {
	for k, v := range p.requests {
		if now.Sub(v.created) > requestTTL {
			delete(p.requests, k)
		}
	}
	for k, v := range p.mailed {
		if now.Sub(v[len(v)-1]) > time.Hour {
			delete(p.mailed, k)
		}
	}
}

func personName(name string) bool {
	if len(name) < 3 || len(name) > 32 || slices.Contains(takenNames, name) {
		return false
	}
	for i, r := range name {
		letter := r >= 'a' && r <= 'z'
		if !letter && (i == 0 || !(r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-')) {
			return false
		}
	}
	// An ID made here is never a name.
	return !(len(name) == 25 && name[0] == 'u' && isHexText(name[1:]))
}

func isHexText(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil
}

func mailAddress(s string) string {
	s = strings.TrimSpace(s)
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s || len(s) > 254 || strings.ContainsAny(s, "\r\n \"") || !strings.Contains(s[strings.LastIndex(s, "@"):], ".") {
		return ""
	}
	return strings.ToLower(s)
}

// open remembers a request and sends its code. It says nothing about who has
// an account: the answer is the same, and only the mail tells.
func (p *Provider) open(q *request) (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	q.digits, q.created = fmt.Sprintf("%06d", n), p.Now()
	id := secret.Token(24)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gc()
	if len(p.requests) >= maxRequests {
		return "", errors.New("busy")
	}
	recent := slices.DeleteFunc(p.mailed[q.mail], func(t time.Time) bool { return q.created.Sub(t) > time.Hour })
	if len(recent) >= mailsAnHour {
		return "", errors.New("later")
	}
	if q.mail != "" {
		p.mailed[q.mail] = append(recent, q.created)
	}
	p.requests[id] = q
	return id, nil
}

func (p *Provider) accountStart(w http.ResponseWriter, r *http.Request) {
	if p.Closed {
		fail(w, http.StatusForbidden, "closed")
		return
	}
	var in struct{ Name, Mail string }
	if r.Header.Get(csrfHeader) == "" || !readJSON(r, &in) {
		fail(w, http.StatusBadRequest, "invalid_request")
		return
	}
	name, address := strings.ToLower(strings.TrimSpace(in.Name)), mailAddress(in.Mail)
	if !personName(name) {
		fail(w, http.StatusBadRequest, "name")
		return
	}
	if address == "" {
		fail(w, http.StatusBadRequest, "mail")
		return
	}
	free, known := true, ""
	p.Store.View(func(st *store.State) error {
		free = st.Free(name)
		if u := st.ByMail(address); u != nil {
			known = u.Name
		}
		return nil
	})
	if !free {
		fail(w, http.StatusConflict, "taken")
		return
	}
	q := &request{name: name, mail: address}
	id, err := p.open(q)
	if err != nil {
		fail(w, http.StatusTooManyRequests, err.Error())
		return
	}
	at := hostOf(p.Issuer)
	if known != "" {
		// The code stays here: this address has its account already.
		p.mu.Lock()
		q.digits = ""
		p.mu.Unlock()
		p.Mail(address, "You already have an account at "+at, "Somebody, probably you, asked for a new account at "+at+" with this address.\n\nYou already have one, with the user name "+known+". If you lost the password or the authenticator, use \"get back into yours\" on the sign-in page.\n")
	} else {
		p.Mail(address, q.digits+" is your code for "+at, "Your code to create the account "+name+" at "+at+" is\n\n    "+q.digits+"\n\nIt works for 30 minutes. If you did not ask for it, ignore this mail.\n")
	}
	writeJSON(w, http.StatusOK, map[string]string{"request": id})
}

func (p *Provider) recoverStart(w http.ResponseWriter, r *http.Request) {
	var in struct{ Who string }
	if r.Header.Get(csrfHeader) == "" || !readJSON(r, &in) {
		fail(w, http.StatusBadRequest, "invalid_request")
		return
	}
	who := strings.ToLower(strings.TrimSpace(in.Who))
	q := &request{}
	p.Store.View(func(st *store.State) error {
		u := st.Users[who]
		if u == nil {
			u = st.ByMail(who)
		}
		if u != nil && u.Mail != "" {
			q.user, q.name, q.mail = u.ID, u.Name, u.Mail
		}
		return nil
	})
	id, err := p.open(q)
	if err != nil && err.Error() == "later" && q.user != "" {
		// Saying so would tell that the account exists.
		id, err = secret.Token(24), nil
		q.user = ""
	}
	if err != nil {
		fail(w, http.StatusTooManyRequests, err.Error())
		return
	}
	if q.user != "" {
		at := hostOf(p.Issuer)
		p.Mail(q.mail, q.digits+" is your code for "+at, "Your code to get back into the account "+q.name+" at "+at+" is\n\n    "+q.digits+"\n\nIt works for 30 minutes. If you did not ask for it, ignore this mail: the code alone does not open your account.\n")
	}
	writeJSON(w, http.StatusOK, map[string]string{"request": id})
}

// confirm checks the mailed code.
func (p *Provider) accountConfirm(w http.ResponseWriter, r *http.Request) {
	var in struct{ Request, Code string }
	if r.Header.Get(csrfHeader) == "" || !readJSON(r, &in) {
		fail(w, http.StatusBadRequest, "invalid_request")
		return
	}
	p.mu.Lock()
	p.gc()
	q := p.requests[in.Request]
	if q != nil {
		q.tries++
		if q.tries > maxTries {
			delete(p.requests, in.Request)
			q = nil
		}
	}
	good := q != nil && len(q.digits) == 6 && (q.user != "" || q.mail != "") &&
		subtle.ConstantTimeCompare([]byte(q.digits), []byte(strings.TrimSpace(in.Code))) == 1
	if good {
		q.proven = true
		q.seed = secret.NewTOTP()
	}
	p.mu.Unlock()
	if !good {
		fail(w, http.StatusForbidden, "code")
		return
	}
	picture, address := p.enrolPicture(q)
	writeJSON(w, http.StatusOK, map[string]string{"name": q.name, "seed": q.seed, "picture": picture, "address": address})
}

func (p *Provider) enrolPicture(q *request) (picture, address string) {
	at := hostOf(p.Issuer)
	address = "otpauth://totp/" + url.PathEscape(at+":"+q.name) + "?secret=" + q.seed + "&issuer=" + url.QueryEscape(at)
	made, err := qr.Encode(address, qr.M)
	if err != nil {
		return "", address
	}
	made.Scale = 6
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(made.PNG()), address
}

func (p *Provider) proven(id string, back bool) *request {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gc()
	q := p.requests[id]
	if q == nil || !q.proven || back != (q.user != "") {
		return nil
	}
	cp := *q
	return &cp
}

func (p *Provider) drop(id string) {
	p.mu.Lock()
	delete(p.requests, id)
	p.mu.Unlock()
}

func newBackup() (shown, kept []string) {
	for range backupCodes {
		b := make([]byte, 10)
		rand.Read(b)
		c := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
		shown = append(shown, c[:4]+"-"+c[4:8]+"-"+c[8:12]+"-"+c[12:])
		kept = append(kept, backupDigest(c))
	}
	return shown, kept
}

func backupDigest(c string) string {
	c = strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(c))
	sum := sha256.Sum256([]byte("backup\n" + c))
	return hex.EncodeToString(sum[:])
}

func goodPassword(password, name, mail string) bool {
	low := strings.ToLower(password)
	return len(password) >= minPassword && len(password) <= 1024 && low != name && low != mail && strings.Trim(password, password[:1]) != ""
}

func (p *Provider) accountFinish(w http.ResponseWriter, r *http.Request) {
	var in struct{ Request, Flow, Password, OTP string }
	if r.Header.Get(csrfHeader) == "" || !readJSON(r, &in) {
		fail(w, http.StatusBadRequest, "invalid_request")
		return
	}
	q := p.proven(in.Request, false)
	if q == nil {
		fail(w, http.StatusBadRequest, "expired")
		return
	}
	if !goodPassword(in.Password, q.name, q.mail) {
		fail(w, http.StatusBadRequest, "password")
		return
	}
	step, ok := secret.CheckTOTP(q.seed, strings.TrimSpace(in.OTP), p.Now(), 0)
	if !ok {
		fail(w, http.StatusForbidden, "otp")
		return
	}
	hash, err := secret.HashPassword(in.Password)
	if err != nil {
		fail(w, http.StatusInternalServerError, "server_error")
		return
	}
	shown, kept := newBackup()
	u := &store.User{Name: q.name, Mail: q.mail, Password: hash, TOTP: q.seed, TOTPStep: step, Backup: kept}
	if err := p.Store.AddUser(u); errors.Is(err, store.ErrTaken) {
		fail(w, http.StatusConflict, "taken")
		return
	} else if err != nil {
		fail(w, http.StatusInternalServerError, "server_error")
		return
	}
	p.drop(in.Request)
	p.welcome(w, in.Flow, u.ID, shown)
}

// welcome signs the person in and goes on with what they came for.
func (p *Provider) welcome(w http.ResponseWriter, flow, user string, codes []string) {
	s := p.startSession(w, user, store.LevelSecondFactor)
	next := ""
	if f := p.takeFlow(flow); f != nil && f.minLevel <= s.level {
		next = p.next(flow, f, s)
	} else if f != nil {
		next = "/login?flow=" + url.QueryEscape(flow)
	}
	writeJSON(w, http.StatusOK, map[string]any{"codes": codes, "next": next})
}

// recoverFinish takes the mail, already confirmed, and one thing more: the
// password for a new authenticator, the authenticator for a new password, or
// a backup code for either.
func (p *Provider) recoverFinish(w http.ResponseWriter, r *http.Request) {
	var in struct{ Request, Flow, Lost, Password, OTP, Backup, NewPassword, NewOTP string }
	if r.Header.Get(csrfHeader) == "" || !readJSON(r, &in) {
		fail(w, http.StatusBadRequest, "invalid_request")
		return
	}
	q := p.proven(in.Request, true)
	if q == nil {
		fail(w, http.StatusBadRequest, "expired")
		return
	}
	lostPassword, lostBoth := in.Lost == "password", in.Lost == "both"
	hash, step := "", int64(0)
	if lostPassword || lostBoth {
		if !goodPassword(in.NewPassword, q.name, q.mail) {
			fail(w, http.StatusBadRequest, "password")
			return
		}
		var err error
		if hash, err = secret.HashPassword(in.NewPassword); err != nil {
			fail(w, http.StatusInternalServerError, "server_error")
			return
		}
	}
	if !lostPassword {
		ok := false
		if step, ok = secret.CheckTOTP(q.seed, strings.TrimSpace(in.NewOTP), p.Now(), 0); !ok {
			fail(w, http.StatusForbidden, "otp")
			return
		}
	}
	shown, kept := newBackup()
	wrong := false
	err := p.Store.Update(func(st *store.State) error {
		u := st.ByID(q.user)
		if u == nil {
			return store.ErrNotFound
		}
		now := p.Now()
		if now.Before(u.LockedUntil) {
			return errLocked
		}
		proof := false
		if in.Backup != "" {
			if i := slices.Index(u.Backup, backupDigest(in.Backup)); i >= 0 {
				u.Backup, proof = slices.Delete(u.Backup, i, i+1), true
			}
		} else if lostPassword && u.TOTP != "" {
			var used int64
			if used, proof = secret.CheckTOTP(u.TOTP, strings.TrimSpace(in.OTP), now, u.TOTPStep); proof {
				u.TOTPStep = used
			}
		} else if !lostPassword && !lostBoth {
			proof, _ = secret.CheckPassword(u.Password, in.Password)
		}
		if !proof {
			wrong = true
			u.Failures++
			if u.Failures >= lockAfter {
				u.LockedUntil = now.Add(min(lockBase<<min(u.Failures-lockAfter, 6), maxLock))
			}
			return nil
		}
		if hash != "" {
			u.Password = hash
		}
		if !lostPassword {
			u.TOTP, u.TOTPStep = q.seed, step
		}
		u.Backup, u.Failures, u.LockedUntil, u.SignedOut = kept, 0, time.Time{}, now
		st.DropGrants(u.ID)
		return nil
	})
	switch {
	case errors.Is(err, errLocked):
		fail(w, http.StatusTooManyRequests, "locked")
		return
	case errors.Is(err, store.ErrNotFound):
		fail(w, http.StatusBadRequest, "expired")
		return
	case err != nil:
		fail(w, http.StatusInternalServerError, "server_error")
		return
	case wrong:
		fail(w, http.StatusForbidden, "proof")
		return
	}
	p.drop(in.Request)
	at, what := hostOf(p.Issuer), "authenticator"
	if lostPassword {
		what = "password"
	} else if lostBoth {
		what = "password and authenticator"
	}
	p.Mail(q.mail, "New "+what+" for your account at "+at, "The account "+q.name+" at "+at+" has a new "+what+" and new backup codes. Every other browser was signed out.\n\nIf this was not you, write to the people who run "+at+" at once.\n")
	p.welcome(w, in.Flow, q.user, shown)
}

// Mailer hands letters to a sendmail program without keeping anybody waiting.
func Mailer(program, from string) func(to, subject, body string) {
	slots := make(chan struct{}, 8)
	return func(to, subject, body string) {
		var letter bytes.Buffer
		fmt.Fprintf(&letter, "From: <%s>\nTo: <%s>\nSubject: %s\nDate: %s\nMIME-Version: 1.0\nContent-Type: text/plain; charset=utf-8\nAuto-Submitted: auto-generated\n\n%s", from, to, subject, time.Now().Format(time.RFC1123Z), body)
		go func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, program, "-t", "-i")
			cmd.Stdin = &letter
			if out, err := cmd.CombinedOutput(); err != nil {
				fmt.Printf("mail not sent: %v %.200s\n", err, out)
			}
		}()
	}
}
