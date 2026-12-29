package provider

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/singularityos-lab/sinty-identity/internal/store"
)

type portal struct {
	srv      *httptest.Server
	id       string
	redirect string
	asked    int
}

func newPortal(t *testing.T, change func(map[string]any)) *portal {
	p := &portal{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.asked++
		doc := map[string]any{"client_id": p.id, "client_name": "Portal", "redirect_uris": []string{p.redirect}, "token_endpoint_auth_method": "none"}
		if change != nil {
			change(doc)
		}
		json.NewEncoder(w).Encode(doc)
	}))
	t.Cleanup(p.srv.Close)
	p.id, p.redirect = p.srv.URL+"/client.json", p.srv.URL+"/cb"
	return p
}

func (b *browser) get(address string) (int, string) {
	resp, err := b.c.Get(b.l.srv.URL + address)
	if err != nil {
		b.l.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out strings.Builder
	buf := make([]byte, 1<<16)
	for {
		n, err := resp.Body.Read(buf)
		out.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return resp.StatusCode, out.String()
}

func (b *browser) signInTo(p *portal) string {
	status, out := b.post("/login/password", map[string]any{"flow": b.flow(p.id, p.redirect), "user": "alice", "password": "Corr3ct horse", "otp": b.l.otp()})
	if status != http.StatusOK {
		b.l.t.Fatalf("sign-in: %d %v", status, out)
	}
	return out["next"].(string)
}

func (l *lab) admin(on bool) {
	l.p.Store.Update(func(s *store.State) error {
		s.Users["alice"].Admin = on
		return nil
	})
}

func TestExternalApplicationNeedsAnAdministrator(t *testing.T) {
	l := newLab(t)
	p := newPortal(t, nil)
	b := l.browser()
	next := b.signInTo(p)
	if !strings.HasPrefix(next, "/allow?flow=") {
		t.Fatalf("an application nobody allowed got %s", next)
	}
	if _, page := b.get(next); !strings.Contains(page, "not allowed yet") || strings.Contains(page, `id="allow"`) {
		t.Fatal("a person who is not an administrator is offered to allow it")
	}
	flow := strings.TrimPrefix(next, "/allow?flow=")
	if status, out := b.post("/allow", map[string]any{"flow": flow, "allow": true}); status != http.StatusForbidden {
		t.Fatalf("allowed without an administrator: %d %v", status, out)
	}
	l.admin(true)
	if _, page := b.get(next); !strings.Contains(page, `id="allow"`) {
		t.Fatal("the administrator is not asked")
	}
	status, out := b.post("/allow", map[string]any{"flow": flow, "allow": true})
	if status != http.StatusOK {
		t.Fatalf("allow: %d %v", status, out)
	}
	status, tokens := b.exchange(p.id, "", p.redirect, codeOf(t, out["next"].(string)), b.verifier)
	if status != http.StatusOK || tokens["refresh_token"] != nil {
		t.Fatalf("exchange: %d %v", status, tokens)
	}
	if c := l.idToken(tokens, p.id); c.Sub != "id-alice" || c.Acr != "sinty:2" {
		t.Fatalf("claims %+v", c)
	}
	l.admin(false)
	asked := p.asked
	if next := l.browser().signInTo(p); !strings.HasPrefix(next, p.redirect) {
		t.Fatalf("allowed once, still asks: %s", next)
	}
	if p.asked != asked {
		t.Fatal("an allowed application is described again")
	}
	if l.p.firstDeviceGrant(&http.Request{Header: http.Header{"Authorization": {"Bearer " + tokens["access_token"].(string)}}}, "id-alice") != "" {
		t.Fatal("an external application can trust a device")
	}
}

func TestExternalApplicationRefused(t *testing.T) {
	l := newLab(t)
	l.admin(true)
	p := newPortal(t, nil)
	b := l.browser()
	flow := strings.TrimPrefix(b.signInTo(p), "/allow?flow=")
	_, out := b.post("/allow", map[string]any{"flow": flow, "allow": false})
	u, _ := url.Parse(out["next"].(string))
	if u.Query().Get("error") != "access_denied" || u.Query().Get("iss") != l.srv.URL {
		t.Fatalf("refusal: %v", out)
	}
	if l.p.admitted(&store.Client{ID: p.id, External: true}) {
		t.Fatal("a refused application is allowed")
	}
}

func TestExternalDescriptions(t *testing.T) {
	l := newLab(t)
	for name, change := range map[string]func(map[string]any){
		"another id":       func(d map[string]any) { d["client_id"] = "https://other.example/client.json" },
		"another redirect": func(d map[string]any) { d["redirect_uris"] = []string{"https://other.example/cb"} },
		"no name":          func(d map[string]any) { d["client_name"] = "" },
		"control in name":  func(d map[string]any) { d["client_name"] = "Sinty\u202eDeveloper" },
		"a secret":         func(d map[string]any) { d["token_endpoint_auth_method"] = "client_secret_post" },
	} {
		p := newPortal(t, change)
		if resp := l.browser().authorize(p.id, p.redirect, nil); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d", name, resp.StatusCode)
		}
	}
	p := newPortal(t, nil)
	if resp := l.browser().authorize(p.id, "https://other.example/cb", nil); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("redirect not described: %d", resp.StatusCode)
	}
	if resp := l.browser().authorize(p.id, p.redirect, url.Values{"scope": {"none"}}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("an application nobody allowed gets a redirect: %d", resp.StatusCode)
	}
	moved := httptest.NewServer(http.RedirectHandler(p.id, http.StatusFound))
	defer moved.Close()
	if _, err := Describe(t.Context(), moved.URL+"/client.json", true); err == nil {
		t.Error("a redirected description is accepted")
	}
}

func TestExternalAddresses(t *testing.T) {
	for id, ok := range map[string]bool{
		"https://dev.example/client.json": true, "http://dev.example/client.json": false, "http://127.0.0.1:1/c": false,
		"https://dev.example": false, "https://dev.example/": false, "https://a@dev.example/c": false, "https://dev.example/c?x=1": false,
	} {
		if _, err := externalAddress(id, false); (err == nil) != ok {
			t.Errorf("%s: %v", id, err)
		}
	}
	for ip, ok := range map[string]bool{
		"1.1.1.1": true, "2606:4700::1111": true, "127.0.0.1": false, "10.0.0.1": false, "192.168.1.1": false, "169.254.169.254": false,
		"100.64.0.1": false, "0.0.0.0": false, "::1": false, "fe80::1": false, "fd00::1": false, "::ffff:10.0.0.1": false, "64:ff9b::a00:1": false,
	} {
		if publicAddress(netip.MustParseAddr(ip)) != ok {
			t.Errorf("%s: want %v", ip, ok)
		}
	}
	if _, err := Describe(t.Context(), "https://127.0.0.1:9/client.json", false); err == nil || !strings.Contains(err.Error(), "public address") {
		t.Errorf("a private address is read: %v", err)
	}
}
