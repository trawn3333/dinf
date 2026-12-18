// Package dnsx queries DNS and classifies nameservers and zone transfers.
package dnsx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/trawn3333/dinf/internal/normalize"
	"github.com/trawn3333/dinf/internal/stable"
)

// Resolver is a small recursive client. It is safe for concurrent use.
type Resolver struct {
	Servers []string
	Timeout time.Duration
}

// SystemServers reads /etc/resolv.conf.
func SystemServers() []string {
	conf, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil || conf == nil {
		return nil
	}
	port := conf.Port
	if port == "" {
		port = "53"
	}
	var out []string
	for _, s := range conf.Servers {
		out = append(out, net.JoinHostPort(s, port))
	}
	return out
}

// PublicServers are used when the system resolver fails or is not configured.
func PublicServers() []string {
	return []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"}
}

// New builds a resolver. An empty server list means system resolvers plus public fallbacks.
func New(servers []string) *Resolver {
	if len(servers) == 0 {
		seen := map[string]struct{}{}
		for _, s := range append(SystemServers(), PublicServers()...) {
			if _, ok := seen[s]; ok {
				continue
			}
			seen[s] = struct{}{}
			servers = append(servers, s)
		}
	}
	if len(servers) == 0 {
		servers = PublicServers()
	}
	return &Resolver{Servers: servers, Timeout: 4 * time.Second}
}

// Exchange sends one query. Transient timeouts and SERVFAIL are retried.
// The returned server is the one that answered. NXDOMAIN is success with no data.
func (r *Resolver) Exchange(ctx context.Context, name string, qtype uint16) (*dns.Msg, string, error) {
	var msg *dns.Msg
	var srv string
	err := stable.Do(ctx, func() error {
		var e error
		msg, srv, e = r.exchangeOnce(ctx, name, qtype)
		return e
	})
	if err != nil {
		return nil, "", err
	}
	return msg, srv, nil
}

func (r *Resolver) exchangeOnce(ctx context.Context, name string, qtype uint16) (*dns.Msg, string, error) {
	if len(r.Servers) == 0 {
		return nil, "", errors.New("no resolvers")
	}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = true
	m.SetEdns0(1232, true)
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	var last error
	for _, srv := range r.Servers {
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		resp, err := exchange(ctx, m, srv, timeout)
		if err != nil {
			last = err
			continue
		}
		if resp.Rcode == dns.RcodeServerFailure || resp.Rcode == dns.RcodeRefused {
			last = fmt.Errorf("%s returned %s", srv, dns.RcodeToString[resp.Rcode])
			continue
		}
		return resp, srv, nil
	}
	if last == nil {
		last = errors.New("no resolvers")
	}
	return nil, "", last
}

func exchange(ctx context.Context, m *dns.Msg, srv string, timeout time.Duration) (*dns.Msg, error) {
	c := &dns.Client{Timeout: timeout, Net: "udp"}
	resp, _, err := c.ExchangeContext(ctx, m, srv)
	if err != nil {
		return nil, err
	}
	if resp != nil && resp.Truncated {
		c.Net = "tcp"
		resp, _, err = c.ExchangeContext(ctx, m, srv)
		if err != nil {
			return nil, err
		}
	}
	return resp, nil
}

// LookupTXT returns joined TXT strings. A name that does not exist is an empty list.
func (r *Resolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	msg, _, err := r.Exchange(ctx, name, dns.TypeTXT)
	if err != nil {
		return nil, err
	}
	if msg.Rcode == dns.RcodeNameError {
		return nil, nil
	}
	var out []string
	for _, rr := range msg.Answer {
		if txt, ok := rr.(*dns.TXT); ok {
			out = append(out, strings.Join(txt.Txt, ""))
		}
	}
	return out, nil
}

// Resolve returns A/AAAA addresses and the first CNAME. NXDOMAIN is an empty result.
func (r *Resolver) Resolve(ctx context.Context, name string) (ips []string, cname string, err error) {
	amsg, _, err := r.Exchange(ctx, name, dns.TypeA)
	if err != nil {
		return nil, "", err
	}
	if amsg.Rcode == dns.RcodeNameError {
		return nil, "", nil
	}
	ips, cname = addrsFrom(amsg, cname)
	aaaa, _, err := r.Exchange(ctx, name, dns.TypeAAAA)
	if err != nil {
		if len(ips) > 0 || cname != "" {
			return uniqueIPs(ips), cname, nil
		}
		return nil, "", err
	}
	if aaaa.Rcode != dns.RcodeNameError {
		var more []string
		more, cname = addrsFrom(aaaa, cname)
		ips = append(ips, more...)
	}
	return uniqueIPs(ips), cname, nil
}

func addrsFrom(msg *dns.Msg, cname string) ([]string, string) {
	var ips []string
	if msg == nil {
		return nil, cname
	}
	for _, rr := range msg.Answer {
		switch v := rr.(type) {
		case *dns.A:
			if ip := v.A.String(); ip != "<nil>" {
				ips = append(ips, ip)
			}
		case *dns.AAAA:
			if ip := v.AAAA.String(); ip != "<nil>" {
				ips = append(ips, ip)
			}
		case *dns.CNAME:
			if cname == "" {
				cname = normalize.Host(v.Target)
			}
		}
	}
	return ips, cname
}

func uniqueIPs(in []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, ip := range in {
		if ip == "" || ip == "<nil>" {
			continue
		}
		if _, ok := seen[ip]; ok {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	return out
}
