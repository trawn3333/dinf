// Package normalize turns user input into a DNS name.
package normalize

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"golang.org/x/net/idna"
)

// Domain accepts a bare name or a URL and returns an ASCII FQDN without a trailing dot.
func Domain(input string) (string, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return "", errors.New("domain is required")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", errors.New("domain contains whitespace")
	}
	if i := strings.Index(s, "://"); i >= 0 || strings.ContainsAny(s, "/?") {
		raw := s
		if !strings.Contains(raw, "://") {
			raw = "https://" + raw
		}
		u, err := url.Parse(raw)
		if err != nil {
			return "", fmt.Errorf("invalid domain: %w", err)
		}
		s = u.Hostname()
	}
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimSuffix(s, ".")
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.ToLower(s)
	ascii, err := idna.Lookup.ToASCII(s)
	if err != nil {
		return "", fmt.Errorf("invalid domain: %w", err)
	}
	ascii = strings.ToLower(ascii)
	if ascii == "" || len(ascii) > 253 || strings.Count(ascii, ".") < 1 {
		return "", errors.New("invalid domain name")
	}
	if net.ParseIP(ascii) != nil {
		return "", errors.New("expected a domain name, not an IP address")
	}
	for _, lab := range strings.Split(ascii, ".") {
		if lab == "" || len(lab) > 63 {
			return "", errors.New("invalid domain name")
		}
		for _, c := range lab {
			if c == '-' || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
				continue
			}
			return "", errors.New("invalid domain name")
		}
		if lab[0] == '-' || lab[len(lab)-1] == '-' {
			return "", errors.New("invalid domain name")
		}
	}
	return ascii, nil
}

// Host lowercases a DNS name and strips a trailing dot.
func Host(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

// Under reports whether name is domain or a subdomain of it.
func Under(name, domain string) bool {
	name = Host(name)
	domain = Host(domain)
	return name == domain || strings.HasSuffix(name, "."+domain)
}

// Label returns the leftmost label.
func Label(host string) string {
	host = Host(host)
	if i := strings.IndexByte(host, '.'); i >= 0 {
		return host[:i]
	}
	return host
}
