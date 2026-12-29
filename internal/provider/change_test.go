package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/singularityos-lab/sinty-identity/device"
	"github.com/singularityos-lab/sinty-identity/internal/store"
	"github.com/singularityos-lab/sinty-identity/organization"
)

const cloudBack = "https://cloud.example/cb"

func (l *lab) signIn(b *browser, user string) (int, idClaims) {
	flow := b.flow("cloud", cloudBack)
	s, out := b.post("/login/password", map[string]any{"flow": flow, "user": user, "password": "Corr3ct horse", "otp": l.otp()})
	if s != http.StatusOK {
		return s, idClaims{}
	}
	s, tokens := b.exchange("cloud", "", cloudBack, codeOf(l.t, out["next"].(string)), b.verifier)
	if s != http.StatusOK {
		return s, idClaims{}
	}
	return s, l.idToken(tokens, "cloud")
}

func (l *lab) device(ctx context.Context) *device.Client {
	k, _ := device.NewSoftwareKey()
	d := &device.Client{Issuer: l.srv.URL, Signer: k, Now: l.clock}
	access := l.offlineSignIn(l.browser())["access_token"].(string)
	if _, trusted, err := d.EnrollWithToken(ctx, access, "alice@id.example", "Laptop", "device"); err != nil || !trusted {
		l.t.Fatal("device not trusted", err)
	}
	return d
}

func (l *lab) confirm(ctx context.Context, d *device.Client, user string) idClaims {
	l.t.Helper()
	b := l.browser()
	flow := b.flow("cloud", cloudBack)
	_, out := b.post("/login/device", map[string]any{"flow": flow, "user": user})
	reqs, err := d.Pending(ctx)
	if err != nil || len(reqs) != 1 {
		l.t.Fatal("the request did not reach the device", reqs, err)
	}
	if err := d.Answer(ctx, reqs[0], out["number"].(string), true); err != nil {
		l.t.Fatal(err)
	}
	_, status := b.post("/login/status", map[string]any{"approval": out["approval"]})
	next, _ := status["next"].(string)
	_, tokens := b.exchange("cloud", "", cloudBack, codeOf(l.t, next), b.verifier)
	return l.idToken(tokens, "cloud")
}

func TestRenamedPersonIsTheSame(t *testing.T) {
	l, ctx := newLab(t), context.Background()
	d := l.device(ctx)
	refresh := l.offlineSignIn(l.browser())["refresh_token"].(string)
	if err := l.p.Store.RenameUser("alice", "alice.b"); err != nil {
		t.Fatal(err)
	}
	if s, _ := l.signIn(l.browser(), "alice"); s != http.StatusUnauthorized {
		t.Error("the old name still signs in", s)
	}
	if s, c := l.signIn(l.browser(), "alice.b"); s != http.StatusOK || c.Sub != "id-alice" || c.Name != "alice.b" {
		t.Error("the renamed person is somebody else", s, c)
	}
	if c := l.confirm(ctx, d, "alice.b"); c.Sub != "id-alice" || c.Acr != "sinty:3" {
		t.Error("the device lost its person", c)
	}
	if s, _ := l.refresh("desktop", refresh); s != http.StatusOK {
		t.Error("the desktop has to sign in again", s)
	}
}

func TestPersonWhoLeft(t *testing.T) {
	l, ctx := newLab(t), context.Background()
	d := l.device(ctx)
	b := l.browser()
	refresh := l.offlineSignIn(b)["refresh_token"].(string)
	hash := ""
	l.p.Store.View(func(st *store.State) error { hash = st.Users["alice"].Password; return nil })
	if err := l.p.Store.RemoveUser("alice"); err != nil {
		t.Fatal(err)
	}
	if err := l.p.Store.AddUser(&store.User{Name: "alice", Password: hash, TOTP: l.seed}); err != nil {
		t.Fatal(err)
	}
	if resp := b.authorize("cloud", cloudBack, nil); !strings.HasPrefix(resp.Header.Get("Location"), "/login") {
		t.Error("the browser of the person who left is still signed in")
	}
	if s, _ := l.refresh("desktop", refresh); s == http.StatusOK {
		t.Error("the desktop of the person who left is still signed in")
	}
	if _, err := d.Pending(ctx); err == nil {
		t.Error("the device of the person who left still answers")
	}
	if s, c := l.signIn(l.browser(), "alice"); s != http.StatusOK || c.Sub == "id-alice" {
		t.Error("the new alice is the old one", s, c)
	}
}

func TestNewPasswordEndsSessions(t *testing.T) {
	l := newLab(t)
	b := l.browser()
	l.signIn(b, "alice")
	l.now = l.now.Add(time.Minute)
	hash := ""
	l.p.Store.View(func(st *store.State) error { hash = st.Users["alice"].Password; return nil })
	if err := l.p.Store.SetPassword("alice", hash, l.now); err != nil {
		t.Fatal(err)
	}
	if resp := b.authorize("cloud", cloudBack, nil); !strings.HasPrefix(resp.Header.Get("Location"), "/login") {
		t.Error("an old session survived the new password")
	}
	if s, _ := l.signIn(b, "alice"); s != http.StatusOK {
		t.Error("the person is locked out", s)
	}
}

func TestKeyChangedWhileInUse(t *testing.T) {
	l, ctx := newLab(t), context.Background()
	d := l.device(ctx)
	access := l.offlineSignIn(l.browser())["access_token"].(string)
	info := func() int {
		req, _ := http.NewRequest(http.MethodGet, l.srv.URL+"/userinfo", nil)
		req.Header.Set("Authorization", "Bearer "+access)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	// Another process, as the command line does while the server runs.
	other, err := store.OpenExisting(l.p.Store.Path())
	if err != nil {
		t.Fatal(err)
	}
	if err := other.RotateKey(false, l.now); err != nil {
		t.Fatal(err)
	}
	if info() != http.StatusOK {
		t.Error("a token in use stopped working")
	}
	if c := l.confirm(ctx, d, "alice"); c.Sub != "id-alice" {
		t.Error("the device stopped working", c)
	}
	if err := other.RotateKey(true, l.now); err != nil {
		t.Fatal(err)
	}
	if info() != http.StatusUnauthorized {
		t.Error("a token signed with a stolen key still works")
	}
	if s, _ := l.signIn(l.browser(), "alice"); s != http.StatusOK {
		t.Error("nobody can sign in after the change", s)
	}
}

// at sends the requests for a name to the test server, as DNS would.
type at struct{ server string }

func (a at) RoundTrip(r *http.Request) (*http.Response, error) {
	u, _ := url.Parse(a.server)
	c := r.Clone(r.Context())
	c.Host, c.URL.Host = r.URL.Host, u.Host
	return http.DefaultTransport.RoundTrip(c)
}

func TestNewAddress(t *testing.T) {
	l, ctx := newLab(t), context.Background()
	d := l.device(ctx)
	old := l.p.Issuer
	l.p.Issuer, l.p.Former = "http://id.new.example", []string{old}
	if c := l.confirm(ctx, d, "alice"); c.Iss != old {
		t.Error("whoever knows the old address gets another one", c.Iss)
	}
	moved := &http.Client{Transport: at{l.srv.URL}}
	var found struct {
		Issuer    string `json:"issuer"`
		Authorize string `json:"authorization_endpoint"`
	}
	resp, err := moved.Get("http://id.new.example/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	json.Unmarshal(raw, &found)
	if found.Issuer != "http://id.new.example" || found.Authorize != "http://id.new.example/authorize" {
		t.Error("the new address does not describe itself", found)
	}
	d.Issuer, d.HTTP = "http://id.new.example", moved
	if _, err := d.Pending(ctx); err != nil {
		t.Error("the device does not work at the new address", err)
	}
	var docs [2]organization.Document
	for i, base := range []string{old, "http://id.new.example"} {
		resp, err := moved.Get(base + "/.well-known/sinty-organization")
		if err != nil {
			t.Fatal(err)
		}
		json.NewDecoder(resp.Body).Decode(&docs[i])
		resp.Body.Close()
	}
	if docs[0].ID == "" || docs[0].ID != docs[1].ID {
		t.Error("the two addresses are not one organisation", docs)
	}
	if o, err := organization.Verify(docs[1].History); err != nil || o.ID != docs[1].ID {
		t.Error(err)
	}
}
