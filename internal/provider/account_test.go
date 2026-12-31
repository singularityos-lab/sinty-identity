package provider

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/singularityos-lab/sinty-identity/internal/secret"
	"github.com/singularityos-lab/sinty-identity/internal/store"
)

type letter struct{ to, subject, body string }

type postbox struct {
	l    *lab
	b    *browser
	sent []letter
}

func newPostbox(t *testing.T) *postbox {
	l := newLab(t)
	x := &postbox{l: l, b: l.browser()}
	l.p.Mail = func(to, subject, body string) { x.sent = append(x.sent, letter{to, subject, body}) }
	l.srv.Config.Handler = l.p.Handler()
	return x
}

func (x *postbox) code() string {
	return regexp.MustCompile(`\d{6}`).FindString(x.sent[len(x.sent)-1].body)
}

func (x *postbox) post(path string, want int, in map[string]any) map[string]any {
	x.l.t.Helper()
	status, out := x.b.post(path, in)
	if status != want {
		x.l.t.Fatalf("%s: %d %v, expected %d", path, status, out, want)
	}
	return out
}

func (x *postbox) otp(seed string) string {
	c, err := secret.TOTPAt(seed, x.l.p.Now())
	if err != nil {
		x.l.t.Fatal(err)
	}
	return c
}

func (x *postbox) begin(name, mail string) (request, seed string) {
	x.l.t.Helper()
	request = x.post("/account/new", http.StatusOK, map[string]any{"name": name, "mail": mail})["request"].(string)
	out := x.post("/account/confirm", http.StatusOK, map[string]any{"request": request, "code": x.code()})
	if !strings.HasPrefix(out["picture"].(string), "data:image/png;base64,") {
		x.l.t.Fatal("no code to scan")
	}
	return request, out["seed"].(string)
}

func (x *postbox) create(name, mail string) (seed string, codes []any) {
	x.l.t.Helper()
	request, seed := x.begin(name, mail)
	out := x.post("/account/finish", http.StatusOK, map[string]any{"request": request, "password": "a long enough one", "otp": x.otp(seed)})
	return seed, out["codes"].([]any)
}

func (x *postbox) back(who string) (request, seed string) {
	x.l.t.Helper()
	request = x.post("/account/recover", http.StatusOK, map[string]any{"who": who})["request"].(string)
	out := x.post("/account/confirm", http.StatusOK, map[string]any{"request": request, "code": x.code()})
	return request, out["seed"].(string)
}

func (x *postbox) level(user, password, otp string) int {
	level, err := x.l.p.checkPassword(user, password, otp)
	if err != nil {
		x.l.t.Fatal(err)
	}
	return level
}

func (x *postbox) person(name string) store.User {
	var u store.User
	x.l.p.Store.View(func(s *store.State) error {
		if s.Users[name] != nil {
			u = *s.Users[name]
		}
		return nil
	})
	return u
}

func (x *postbox) later(d time.Duration) {
	at := x.l.p.Now().Add(d)
	x.l.p.Now = func() time.Time { return at }
}

func TestAccountCreated(t *testing.T) {
	x := newPostbox(t)
	seed, codes := x.create("carol", "Carol@Example.org")
	if len(codes) != backupCodes {
		t.Fatalf("%d backup codes", len(codes))
	}
	u := x.person("carol")
	if u.Mail != "carol@example.org" || u.Admin || !strings.HasPrefix(u.ID, "u") {
		t.Fatalf("stored %+v", u)
	}
	for _, c := range codes {
		for _, kept := range u.Backup {
			if strings.Contains(kept, c.(string)) {
				t.Fatal("a backup code is stored readable")
			}
		}
	}
	x.later(time.Minute)
	if x.level("carol", "a long enough one", x.otp(seed)) != store.LevelSecondFactor {
		t.Fatal("the new account does not sign in")
	}
}

func TestAccountOnlyWithMail(t *testing.T) {
	l := newLab(t)
	b := l.browser()
	if status, _ := b.post("/account/new", map[string]any{"name": "carol", "mail": "c@example.org"}); status != http.StatusNotFound {
		t.Fatalf("an organisation without mail opens accounts: %d", status)
	}
	if status, _ := b.get("/account/new"); status != http.StatusNotFound {
		t.Fatalf("page: %d", status)
	}
}

func TestClosedTakesNobodyNew(t *testing.T) {
	x := newPostbox(t)
	seed, _ := x.create("carol", "carol@example.org")
	x.l.p.Closed = true
	letters := len(x.sent)
	x.post("/account/new", http.StatusForbidden, map[string]any{"name": "dave", "mail": "dave@example.org"})
	if len(x.sent) != letters {
		t.Fatal("a closed server wrote to somebody new")
	}
	if status, page := x.b.get("/account/new"); status != http.StatusForbidden || !strings.Contains(page, "not taking new accounts") || strings.Contains(page, "<form") {
		t.Fatalf("closed page: %d", status)
	}
	x.later(time.Minute)
	if x.level("carol", "a long enough one", x.otp(seed)) != store.LevelSecondFactor {
		t.Fatal("a closed server locks out who has an account")
	}
	x.back("carol")
}

func TestAccountNames(t *testing.T) {
	x := newPostbox(t)
	for _, name := range []string{"", "ab", "admin", "support", "1abc", "a b", "Über", "u0123456789abcdef01234567", strings.Repeat("a", 33), "a/b", "-abc"} {
		x.post("/account/new", http.StatusBadRequest, map[string]any{"name": name, "mail": "c@example.org"})
	}
	for _, mail := range []string{"", "nothing", "a@b", "a@example.org\nBcc: b@example.org", "Carol <c@example.org>", "a b@example.org"} {
		x.post("/account/new", http.StatusBadRequest, map[string]any{"name": "carol", "mail": mail})
	}
	x.post("/account/new", http.StatusConflict, map[string]any{"name": "alice", "mail": "c@example.org"})
	if len(x.sent) != 0 {
		t.Fatalf("%d letters for refused requests", len(x.sent))
	}
}

func TestAccountNeedsTheMailedCode(t *testing.T) {
	x := newPostbox(t)
	id := x.post("/account/new", http.StatusOK, map[string]any{"name": "carol", "mail": "c@example.org"})["request"]
	x.post("/account/finish", http.StatusBadRequest, map[string]any{"request": id, "password": "a long enough one", "otp": "000000"})
	wrong := "000000"
	if x.code() == wrong {
		wrong = "000001"
	}
	for range maxTries {
		x.post("/account/confirm", http.StatusForbidden, map[string]any{"request": id, "code": wrong})
	}
	x.post("/account/confirm", http.StatusForbidden, map[string]any{"request": id, "code": x.code()})
	if x.person("carol").Name != "" {
		t.Fatal("created without the code")
	}
	id = x.post("/account/new", http.StatusOK, map[string]any{"name": "carol", "mail": "c@example.org"})["request"]
	x.later(requestTTL + time.Second)
	x.post("/account/confirm", http.StatusForbidden, map[string]any{"request": id, "code": x.code()})
}

func TestAccountFinishCanBeRepeated(t *testing.T) {
	x := newPostbox(t)
	id, seed := x.begin("carol", "c@example.org")
	x.post("/account/finish", http.StatusBadRequest, map[string]any{"request": id, "password": "short", "otp": x.otp(seed)})
	x.post("/account/finish", http.StatusBadRequest, map[string]any{"request": id, "password": "aaaaaaaaaaaa", "otp": x.otp(seed)})
	x.post("/account/finish", http.StatusForbidden, map[string]any{"request": id, "password": "a long enough one", "otp": "12345"})
	x.post("/account/finish", http.StatusOK, map[string]any{"request": id, "password": "a long enough one", "otp": x.otp(seed)})
	x.post("/account/finish", http.StatusBadRequest, map[string]any{"request": id, "password": "a long enough one", "otp": x.otp(seed)})
}

func TestTwoPeopleOneName(t *testing.T) {
	x := newPostbox(t)
	first, a := x.begin("carol", "c@example.org")
	second, b := x.begin("carol", "d@example.org")
	third, c := x.begin("dave", "c@example.org")
	x.post("/account/finish", http.StatusOK, map[string]any{"request": first, "password": "a long enough one", "otp": x.otp(a)})
	x.post("/account/finish", http.StatusConflict, map[string]any{"request": second, "password": "a long enough one", "otp": x.otp(b)})
	x.post("/account/finish", http.StatusConflict, map[string]any{"request": third, "password": "a long enough one", "otp": x.otp(c)})
	if x.person("carol").Mail != "c@example.org" {
		t.Fatal("the second one took the account")
	}
}

func TestKnownMailIsToldOnlyByMail(t *testing.T) {
	x := newPostbox(t)
	x.create("carol", "c@example.org")
	id := x.post("/account/new", http.StatusOK, map[string]any{"name": "other", "mail": "c@example.org"})["request"]
	last := x.sent[len(x.sent)-1]
	if !strings.Contains(last.body, "user name carol") || regexp.MustCompile(`\d{6}`).MatchString(last.body) {
		t.Fatalf("letter: %s", last.body)
	}
	x.post("/account/confirm", http.StatusForbidden, map[string]any{"request": id, "code": ""})
	before := len(x.sent)
	id = x.post("/account/recover", http.StatusOK, map[string]any{"who": "nobody"})["request"]
	x.post("/account/confirm", http.StatusForbidden, map[string]any{"request": id, "code": ""})
	x.post("/account/recover", http.StatusOK, map[string]any{"who": "alice"})
	if len(x.sent) != before {
		t.Fatal("a letter for somebody without a mail address")
	}
}

func TestMailsAreLimited(t *testing.T) {
	x := newPostbox(t)
	for range mailsAnHour {
		x.post("/account/new", http.StatusOK, map[string]any{"name": "carol", "mail": "c@example.org"})
	}
	x.post("/account/new", http.StatusTooManyRequests, map[string]any{"name": "carol", "mail": "c@example.org"})
	x.post("/account/new", http.StatusOK, map[string]any{"name": "carol", "mail": "d@example.org"})
	x.later(time.Hour + time.Second)
	x.create("carol", "c@example.org")
	for range mailsAnHour + 2 {
		x.post("/account/recover", http.StatusOK, map[string]any{"who": "carol"})
	}
	if len(x.sent) != 2*mailsAnHour+1 {
		t.Fatalf("%d letters", len(x.sent))
	}
}

func TestLostPassword(t *testing.T) {
	x := newPostbox(t)
	seed, _ := x.create("carol", "c@example.org")
	id := x.person("carol").ID
	x.later(time.Minute)
	request, _ := x.back("c@example.org")
	x.post("/account/recover/finish", http.StatusForbidden, map[string]any{"request": request, "lost": "password", "newPassword": "a different one", "otp": "000000"})
	x.post("/account/recover/finish", http.StatusOK, map[string]any{"request": request, "lost": "password", "newPassword": "a different one", "otp": x.otp(seed)})
	x.later(time.Minute)
	if x.level("carol", "a long enough one", "") != store.LevelNone || x.level("carol", "a different one", x.otp(seed)) != store.LevelSecondFactor {
		t.Fatal("the password did not change")
	}
	if x.person("carol").ID != id {
		t.Fatal("the person changed")
	}
	if last := x.sent[len(x.sent)-1]; !strings.Contains(last.subject, "New password") {
		t.Fatalf("no notice: %s", last.subject)
	}
}

func TestLostAuthenticator(t *testing.T) {
	x := newPostbox(t)
	seed, _ := x.create("carol", "c@example.org")
	x.later(time.Minute)
	request, next := x.back("carol")
	x.post("/account/recover/finish", http.StatusForbidden, map[string]any{"request": request, "lost": "authenticator", "password": "wrong password", "newOTP": x.otp(next)})
	x.post("/account/recover/finish", http.StatusOK, map[string]any{"request": request, "lost": "authenticator", "password": "a long enough one", "newOTP": x.otp(next)})
	x.later(time.Minute)
	if x.level("carol", "a long enough one", x.otp(seed)) != store.LevelNone || x.level("carol", "a long enough one", x.otp(next)) != store.LevelSecondFactor {
		t.Fatal("the authenticator did not change")
	}
}

func TestLostBoth(t *testing.T) {
	x := newPostbox(t)
	_, codes := x.create("carol", "c@example.org")
	x.later(time.Minute)
	request, next := x.back("carol")
	in := map[string]any{"request": request, "lost": "both", "newPassword": "a different one", "newOTP": x.otp(next)}
	x.post("/account/recover/finish", http.StatusForbidden, in)
	in["password"], in["otp"] = "a long enough one", "000000"
	x.post("/account/recover/finish", http.StatusForbidden, in)
	in["backup"] = strings.ToUpper(codes[3].(string))
	x.post("/account/recover/finish", http.StatusOK, in)
	x.later(time.Hour)
	if x.level("carol", "a different one", x.otp(next)) != store.LevelSecondFactor {
		t.Fatal("a backup code did not bring the person back")
	}
	request, next = x.back("carol")
	x.post("/account/recover/finish", http.StatusForbidden, map[string]any{"request": request, "lost": "both", "newPassword": "a third password", "newOTP": x.otp(next), "backup": codes[3]})
	x.post("/account/recover/finish", http.StatusForbidden, map[string]any{"request": request, "lost": "both", "newPassword": "a third password", "newOTP": x.otp(next), "backup": codes[4]})
}

func TestMailAloneOpensNothing(t *testing.T) {
	x := newPostbox(t)
	x.create("carol", "c@example.org")
	before := x.person("carol")
	x.later(time.Minute)
	request, next := x.back("carol")
	for _, lost := range []string{"password", "authenticator", "both", "", "anything"} {
		x.post("/account/recover/finish", http.StatusForbidden, map[string]any{"request": request, "lost": lost, "newPassword": "a different one", "newOTP": x.otp(next)})
	}
	x.post("/account/recover/finish", http.StatusTooManyRequests, map[string]any{"request": request, "lost": "both", "newPassword": "a different one", "newOTP": x.otp(next)})
	after := x.person("carol")
	if after.Password != before.Password || after.TOTP != before.TOTP {
		t.Fatal("changed with the mail alone")
	}
	fresh, seed := x.begin("dave", "d@example.org")
	x.post("/account/recover/finish", http.StatusBadRequest, map[string]any{"request": fresh, "lost": "both", "newPassword": "a different one", "newOTP": x.otp(seed)})
	x.post("/account/finish", http.StatusBadRequest, map[string]any{"request": request, "password": "a different one", "otp": x.otp(next)})
}

func TestAccountGoesOnToTheApplication(t *testing.T) {
	x := newPostbox(t)
	p := newPortal(t, nil)
	flow := x.b.flow(p.id, p.redirect)
	if _, page := x.b.get("/login?flow=" + flow); !strings.Contains(page, "/account/new?flow="+flow) {
		t.Fatal("the sign-in page does not offer an account")
	}
	if status, page := x.b.get("/account/new?flow=" + flow); status != http.StatusOK || !strings.Contains(page, flow) {
		t.Fatalf("page: %d", status)
	}
	if status, _ := x.b.get("/account/recover"); status != http.StatusOK {
		t.Fatalf("page: %d", status)
	}
	request, seed := x.begin("carol", "c@example.org")
	next := x.post("/account/finish", http.StatusOK, map[string]any{"request": request, "flow": flow, "password": "a long enough one", "otp": x.otp(seed)})["next"].(string)
	if !strings.HasPrefix(next, "/allow?flow=") {
		t.Fatalf("goes to %q", next)
	}
}
