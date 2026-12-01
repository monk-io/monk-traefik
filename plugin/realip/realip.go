// Package realip is a Traefik middleware that writes the real client address to a request header.
//
// The client is the first address, walking the chain right to left, that is not a trusted proxy.
// The chain is the X-Forwarded-For entries followed by the connecting peer, which Traefik adds
// only after middlewares have run. A peer that is not trusted is the client: nothing it sent is
// believed. The destination header is always cleared first, so a client-supplied value never
// reaches a backend.
package realip

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
)

// Config is the middleware configuration.
type Config struct {
	// TrustedIPs are the proxies (CIDRs or single addresses) whose forwarding headers are believed.
	TrustedIPs []string `json:"trustedIPs,omitempty"`
	// Header receives the client address. Defaults to X-Real-Ip.
	Header string `json:"header,omitempty"`
}

// CreateConfig returns the default configuration.
func CreateConfig() *Config {
	return &Config{Header: "X-Real-Ip"}
}

type realIP struct {
	next    http.Handler
	trusted []*net.IPNet
	header  string
}

// New builds the middleware.
func New(_ context.Context, next http.Handler, config *Config, _ string) (http.Handler, error) {
	header := config.Header
	if header == "" {
		header = "X-Real-Ip"
	}
	trusted := make([]*net.IPNet, 0, len(config.TrustedIPs))
	for _, entry := range config.TrustedIPs {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if !strings.Contains(entry, "/") {
			if ip := net.ParseIP(entry); ip != nil {
				bits := 32
				if ip.To4() == nil {
					bits = 128
				}
				entry = fmt.Sprintf("%s/%d", entry, bits)
			}
		}
		_, network, err := net.ParseCIDR(entry)
		if err != nil {
			return nil, fmt.Errorf("realip: invalid trusted proxy %q: %w", entry, err)
		}
		trusted = append(trusted, network)
	}
	return &realIP{next: next, trusted: trusted, header: header}, nil
}

func (r *realIP) isTrusted(ip net.IP) bool {
	for _, network := range r.trusted {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func parseAddr(s string) net.IP {
	s = strings.TrimSpace(s)
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	return net.ParseIP(strings.Trim(s, "[]"))
}

// client returns the address of the client, or nil when there is none to report.
func (r *realIP) client(remoteAddr string, forwarded []string) net.IP {
	chain := make([]string, 0, len(forwarded)+1)
	for _, value := range forwarded {
		chain = append(chain, strings.Split(value, ",")...)
	}
	chain = append(chain, remoteAddr)
	for i := len(chain) - 1; i >= 0; i-- {
		if strings.TrimSpace(chain[i]) == "" {
			continue
		}
		ip := parseAddr(chain[i])
		if ip == nil {
			// An entry that is not an address ends the trusted part of the chain.
			return nil
		}
		if !r.isTrusted(ip) {
			return ip
		}
	}
	return nil
}

func (r *realIP) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	req.Header.Del(r.header)
	if ip := r.client(req.RemoteAddr, req.Header.Values("X-Forwarded-For")); ip != nil {
		req.Header.Set(r.header, ip.String())
	}
	r.next.ServeHTTP(rw, req)
}
