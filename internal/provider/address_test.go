package provider

import (
	"net/http/httptest"
	"testing"
)

func TestClientAddress(t *testing.T) {
	for _, c := range []struct{ header, peer, value, want string }{
		{"", "127.0.0.1:1", "203.0.113.7", "127.0.0.1"},
		{"CF-Connecting-IP", "127.0.0.1:1", "203.0.113.7", "203.0.113.7"},
		{"CF-Connecting-IP", "[::1]:1", "2001:db8::7", "2001:db8::7"},
		{"CF-Connecting-IP", "198.51.100.2:1", "203.0.113.7", "198.51.100.2"},
		{"CF-Connecting-IP", "127.0.0.1:1", "<b>bank</b>", "127.0.0.1"},
		{"CF-Connecting-IP", "127.0.0.1:1", "", "127.0.0.1"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.peer
		r.Header.Set("CF-Connecting-IP", c.value)
		if got := (&Provider{AddressHeader: c.header}).clientAddress(r); got != c.want {
			t.Errorf("%+v: %s", c, got)
		}
	}
}
