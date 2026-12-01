package realip

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

var cloudflare = []string{"173.245.48.0/20", "2400:cb00::/32"}

func resolve(t *testing.T, trusted []string, remote string, headers map[string][]string) string {
	t.Helper()
	var got string
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.Header.Get("X-Real-Ip") })
	handler, err := New(context.Background(), next, &Config{TrustedIPs: trusted, Header: "X-Real-Ip"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = remote
	for k, v := range headers {
		req.Header[k] = v
	}
	handler.ServeHTTP(httptest.NewRecorder(), req)
	return got
}

func TestResolve(t *testing.T) {
	cases := []struct {
		name    string
		trusted []string
		remote  string
		headers map[string][]string
		want    string
	}{
		{"no proxies trusted: the peer is the client", nil, "203.0.113.9:5000", nil, "203.0.113.9"},
		{"forged headers from an untrusted peer are ignored", cloudflare, "203.0.113.9:5000",
			map[string][]string{"X-Forwarded-For": {"9.9.9.9"}, "X-Real-Ip": {"8.8.8.8"}, "Cf-Connecting-Ip": {"7.7.7.7"}}, "203.0.113.9"},
		{"a trusted proxy hands over the client it saw", cloudflare, "173.245.48.5:443",
			map[string][]string{"X-Forwarded-For": {"198.51.100.7"}}, "198.51.100.7"},
		{"a forged leftmost entry does not win over the entry the proxy added", cloudflare, "173.245.48.5:443",
			map[string][]string{"X-Forwarded-For": {"9.9.9.9, 198.51.100.7"}}, "198.51.100.7"},
		{"several trusted hops are skipped", cloudflare, "173.245.48.5:443",
			map[string][]string{"X-Forwarded-For": {"198.51.100.7, 173.245.48.9"}}, "198.51.100.7"},
		{"split header lines are one chain", cloudflare, "173.245.48.5:443",
			map[string][]string{"X-Forwarded-For": {"9.9.9.9", "198.51.100.7"}}, "198.51.100.7"},
		{"ipv6 client behind a trusted proxy", cloudflare, "[2400:cb00::1]:443",
			map[string][]string{"X-Forwarded-For": {"2001:db8::5"}}, "2001:db8::5"},
		{"a trusted peer that sent no chain leaves the header unset", cloudflare, "173.245.48.5:443", nil, ""},
		{"a trailing comma is skipped", cloudflare, "173.245.48.5:443",
			map[string][]string{"X-Forwarded-For": {"198.51.100.7, "}}, "198.51.100.7"},
		{"blank entries between hops are skipped", cloudflare, "173.245.48.5:443",
			map[string][]string{"X-Forwarded-For": {"198.51.100.7,, 173.245.48.9"}}, "198.51.100.7"},
		{"garbage in the chain leaves the header unset, never the forged value", cloudflare, "173.245.48.5:443",
			map[string][]string{"X-Forwarded-For": {"not-an-ip"}, "X-Real-Ip": {"8.8.8.8"}}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := resolve(t, c.trusted, c.remote, c.headers); got != c.want {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestInvalidTrustedProxyIsAnError(t *testing.T) {
	if _, err := New(context.Background(), http.NotFoundHandler(), &Config{TrustedIPs: []string{"nonsense"}}, "t"); err == nil {
		t.Fatal("expected an error")
	}
}

func TestSingleAddressAndBlankEntries(t *testing.T) {
	got := resolve(t, []string{" ", "10.1.2.3"}, "10.1.2.3:80", map[string][]string{"X-Forwarded-For": {"198.51.100.7"}})
	if got != "198.51.100.7" {
		t.Fatalf("got %q", got)
	}
}
