package provider

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/singularityos-lab/sinty-identity/internal/store"
)

const (
	describeTTL  = 5 * time.Minute
	describeSize = 1 << 16
	maxDescribed = 256
)

//go:embed allow.html
var allowHTML string

//go:embed allow.js
var allowJS []byte

var allowTemplate = template.Must(template.New("allow").Parse(allowHTML))

type described struct {
	client  *store.Client
	expires time.Time
}

func loopback(host string) bool {
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

// externalAddress parses the address an application of another organisation
// uses as its client id: the https address of its own description. local also
// accepts http on this machine, for tests.
func externalAddress(id string, local bool) (*url.URL, error) {
	u, err := url.Parse(id)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path == "" || u.Path == "/" || len(id) > 512 {
		return nil, errors.New("not the address of an application")
	}
	if u.Scheme != "https" && !(local && u.Scheme == "http" && loopback(u.Hostname())) {
		return nil, errors.New("the address of an application must be https")
	}
	return u, nil
}

var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("2002::/16"),
}

func publicAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, r := range reserved {
		if r.Contains(ip) {
			return false
		}
	}
	return true
}

func describer(local bool) *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second}
	if !local {
		d.Control = func(_, address string, _ syscall.RawConn) error {
			at, err := netip.ParseAddrPort(address)
			if err != nil || !publicAddress(at.Addr()) {
				return errors.New("the application is not on a public address")
			}
			return nil
		}
	}
	return &http.Client{
		Timeout:       10 * time.Second,
		Transport:     &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Describe reads what an application says about itself at its client id. The
// description must name that same address, and every redirect must stay on it.
func Describe(ctx context.Context, id string, local bool) (*store.Client, error) {
	at, err := externalAddress(id, local)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, id, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := describer(local).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the application answered %s", resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, describeSize+1))
	if err != nil || len(raw) > describeSize {
		return nil, errors.New("the description of the application cannot be read")
	}
	var in struct {
		ID        string   `json:"client_id"`
		Name      string   `json:"client_name"`
		Redirects []string `json:"redirect_uris"`
		Method    string   `json:"token_endpoint_auth_method"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, errors.New("the description of the application is not valid")
	}
	if in.ID != id || in.Method != "none" || !plainName(in.Name) || len(in.Redirects) == 0 || len(in.Redirects) > 8 {
		return nil, errors.New("the description of the application is not valid")
	}
	for _, r := range in.Redirects {
		u, err := url.Parse(r)
		if err != nil || u.Scheme != at.Scheme || u.Host != at.Host || u.User != nil || u.Fragment != "" {
			return nil, errors.New("the application returns to another address")
		}
	}
	return &store.Client{ID: id, Name: in.Name, Redirects: in.Redirects, MinLevel: store.LevelSecondFactor, External: true}, nil
}

func plainName(name string) bool {
	if name == "" || len(name) > 64 || strings.TrimSpace(name) != name {
		return false
	}
	for _, r := range name {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func (p *Provider) local() bool {
	u, err := url.Parse(p.Issuer)
	return err == nil && u.Scheme == "http" && loopback(u.Hostname())
}

func (p *Provider) describe(ctx context.Context, id string) (*store.Client, error) {
	if _, err := externalAddress(id, p.local()); err != nil {
		return nil, err
	}
	p.mu.Lock()
	found := p.described[id]
	p.mu.Unlock()
	if found != nil && p.Now().Before(found.expires) {
		return found.client, nil
	}
	select {
	case p.describing <- struct{}{}:
		defer func() { <-p.describing }()
	default:
		return nil, errors.New("too many applications at once")
	}
	c, err := Describe(ctx, id, p.local())
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	if len(p.described) >= maxDescribed {
		clear(p.described)
	}
	p.described[id] = &described{client: c, expires: p.Now().Add(describeTTL)}
	p.mu.Unlock()
	return c, nil
}

func hostOf(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	return u.Host
}

func (p *Provider) admitted(c *store.Client) bool {
	if !c.External {
		return true
	}
	ok := false
	p.Store.View(func(st *store.State) error {
		ok = st.Clients[c.ID] != nil
		return nil
	})
	return ok
}

func (p *Provider) administrator(s *session) bool {
	if s == nil || s.level < store.LevelSecondFactor {
		return false
	}
	ok := false
	p.Store.View(func(st *store.State) error {
		u := st.ByID(s.user)
		ok = u != nil && u.Admin
		return nil
	})
	return ok
}

// next is where a completed sign-in goes: back to the application, or to the
// page where an administrator allows it when nobody has yet.
func (p *Provider) next(id string, f *flow, s *session) string {
	if !p.admitted(f.client) {
		return "/allow?flow=" + url.QueryEscape(id)
	}
	p.mu.Lock()
	delete(p.flows, id)
	p.mu.Unlock()
	return p.finish(f, s)
}

func (p *Provider) allowPage(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("flow")
	f, s := p.takeFlow(id), p.session(r)
	if f == nil || s == nil || s.level < f.minLevel {
		http.Error(w, "This sign-in request has expired. Go back to the application and try again.", http.StatusBadRequest)
		return
	}
	pageHeaders(w)
	allowTemplate.Execute(w, map[string]any{"Flow": id, "Client": f.client.Name, "Host": hostOf(f.client.ID), "Organization": hostOf(p.issuerFor(r)), "User": p.nameOf(s.user), "Admin": p.administrator(s)})
}

func (p *Provider) allowScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Write(allowJS)
}

func (p *Provider) allow(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Flow  string `json:"flow"`
		Allow bool   `json:"allow"`
	}
	if r.Header.Get(csrfHeader) == "" || !readJSON(r, &in) {
		fail(w, http.StatusBadRequest, "invalid_request")
		return
	}
	f, s := p.takeFlow(in.Flow), p.session(r)
	if f == nil || s == nil || s.level < f.minLevel {
		fail(w, http.StatusBadRequest, "expired")
		return
	}
	if !p.administrator(s) {
		fail(w, http.StatusForbidden, "not_administrator")
		return
	}
	if !in.Allow {
		p.mu.Lock()
		delete(p.flows, in.Flow)
		p.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]string{"next": errorAddress(f.redirect, f.state, "access_denied", f.issuer)})
		return
	}
	if err := Allow(p.Store, f.client, p.nameOf(s.user), p.Now()); err != nil {
		fail(w, http.StatusInternalServerError, "server_error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"next": p.next(in.Flow, f, s)})
}

// Allow lets the people of this organisation sign in to an application of
// another one.
func Allow(st *store.Store, c *store.Client, by string, now time.Time) error {
	return st.Update(func(s *store.State) error {
		if s.Clients[c.ID] != nil {
			return nil
		}
		kept := *c
		kept.Allowed = now
		kept.AllowedBy = by
		s.Clients[c.ID] = &kept
		return nil
	})
}
