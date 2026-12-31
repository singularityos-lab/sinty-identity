package provider

import (
	_ "embed"
	"html/template"
	"net/http"
)

//go:embed login.html
var loginHTML string

//go:embed login.js
var loginJS []byte

var loginTemplate = template.Must(template.New("login").Parse(loginHTML))

func (p *Provider) loginPage(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("flow")
	f := p.takeFlow(id)
	if f == nil {
		http.Error(w, "This sign-in request has expired. Go back to the application and try again.", http.StatusBadRequest)
		return
	}
	pageHeaders(w)
	host := ""
	if f.client.External {
		host = hostOf(f.client.ID)
	}
	loginTemplate.Execute(w, map[string]any{"Flow": id, "Client": f.client.Name, "Host": host, "Issuer": p.Issuer, "Organization": hostOf(p.issuerFor(r)), "PasswordAllowed": f.minLevel <= 2, "Open": p.Mail != nil && !p.Closed, "Recover": p.Mail != nil})
}

func pageHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
}

func (p *Provider) loginScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Write(loginJS)
}
