// Package ipinfo looks up address ownership with Team Cymru's DNS service.
package ipinfo

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/miekg/dns"

	"github.com/trawn3333/dinf/internal/dnsx"
	"github.com/trawn3333/dinf/internal/model"
	"github.com/trawn3333/dinf/internal/normalize"
	"github.com/trawn3333/dinf/internal/stable"
)

// Lookup fills PTR, ASN, and a hosting/CDN guess. Failures leave the address usable.
func Lookup(ctx context.Context, r *dnsx.Resolver, ip string) model.IP {
	out := model.IP{Address: ip, LookupStatus: model.StatusOK}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		out.LookupStatus = model.StatusFailed
		out.LookupError = "invalid address"
		return out
	}
	out.Private = IsNonPublic(parsed)
	if out.Private || r == nil {
		out.LookupStatus = "skipped"
		return out
	}
	if ptr, err := lookupPTR(ctx, r, parsed); err != nil {
		out.LookupStatus = model.StatusFailed
		out.LookupError = "failed to retrieve: " + stable.SanitizeError(err.Error())
	} else {
		out.PTR = ptr
	}
	name := cymruOrigin(parsed)
	if name == "" {
		return out
	}
	txts, err := r.LookupTXT(ctx, name)
	if err != nil {
		out.LookupStatus = model.StatusFailed
		out.LookupError = "failed to retrieve: " + stable.SanitizeError(err.Error())
		return out
	}
	if len(txts) == 0 {
		return out
	}
	asn, prefix, cc, reg, err := ParseOrigin(txts[0])
	if err != nil {
		return out
	}
	out.ASN = asn
	out.Prefix = prefix
	out.Country = cc
	out.Registry = reg
	if asn > 0 {
		asTxt, err := r.LookupTXT(ctx, fmt.Sprintf("AS%d.asn.cymru.com", asn))
		if err == nil && len(asTxt) > 0 {
			if name, _, perr := ParseASN(asTxt[0]); perr == nil {
				out.ASName = name
				out.Network, out.NetworkRole = FromAS(name)
			}
		}
	}
	return out
}

func lookupPTR(ctx context.Context, r *dnsx.Resolver, ip net.IP) (string, error) {
	arpa, err := reverse(ip)
	if err != nil {
		return "", err
	}
	msg, _, err := r.Exchange(ctx, arpa, dns.TypePTR)
	if err != nil || msg == nil {
		if err == nil {
			err = fmt.Errorf("no response")
		}
		return "", err
	}
	if msg.Rcode == dns.RcodeNameError {
		return "", nil
	}
	for _, rr := range msg.Answer {
		if ptr, ok := rr.(*dns.PTR); ok {
			return normalize.Host(ptr.Ptr), nil
		}
	}
	return "", nil
}

func reverse(ip net.IP) (string, error) {
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", v4[3], v4[2], v4[1], v4[0]), nil
	}
	v6 := ip.To16()
	if v6 == nil {
		return "", fmt.Errorf("bad ip")
	}
	var b strings.Builder
	for i := len(v6) - 1; i >= 0; i-- {
		fmt.Fprintf(&b, "%x.%x.", v6[i]&0x0f, v6[i]>>4)
	}
	b.WriteString("ip6.arpa")
	return b.String(), nil
}

func cymruOrigin(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", v4[3], v4[2], v4[1], v4[0])
	}
	arpa, err := reverse(ip)
	if err != nil {
		return ""
	}
	return arpa + ".origin6.asn.cymru.com"
}

// ParseOrigin parses a Team Cymru origin TXT value.
func ParseOrigin(s string) (asn int, prefix, country, registry string, err error) {
	fields := splitPipe(s)
	if len(fields) < 4 {
		return 0, "", "", "", fmt.Errorf("short cymru origin")
	}
	asn, err = strconv.Atoi(fields[0])
	if err != nil {
		return 0, "", "", "", err
	}
	return asn, fields[1], strings.ToUpper(fields[2]), strings.ToLower(fields[3]), nil
}

// ParseASN parses a Team Cymru AS-name TXT value.
func ParseASN(s string) (name, country string, err error) {
	fields := splitPipe(s)
	if len(fields) < 5 {
		return "", "", fmt.Errorf("short cymru asn")
	}
	return fields[4], strings.ToUpper(fields[1]), nil
}

func splitPipe(s string) []string {
	s = strings.Trim(s, `"`)
	parts := strings.Split(s, "|")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		out = append(out, strings.TrimSpace(p))
	}
	return out
}

// FromAS maps an AS name to a CDN or host.
func FromAS(asName string) (network, role string) {
	u := strings.ToUpper(asName)
	rules := []struct{ needle, network, role string }{
		{"LINODE", "Akamai (Linode)", "hosting"},
		{"CLOUDFLARE", "Cloudflare", "cdn"},
		{"FASTLY", "Fastly", "cdn"},
		{"CLOUDFRONT", "Amazon CloudFront", "cdn"},
		{"EDGECAST", "Edgio", "cdn"},
		{"AKAMAI", "Akamai", "cdn"},
		{"AMAZON", "Amazon Web Services", "hosting"},
		{"GOOGLE", "Google", "hosting"},
		{"MICROSOFT", "Microsoft", "hosting"},
		{"AZURE", "Microsoft Azure", "hosting"},
		{"DIGITALOCEAN", "DigitalOcean", "hosting"},
		{"HETZNER", "Hetzner", "hosting"},
		{"OVH", "OVH", "hosting"},
		{"GITHUB", "GitHub", "hosting"},
		{"AUTOMATTIC", "Automattic", "hosting"},
		{"SHOPIFY", "Shopify", "hosting"},
		{"SQUARESPACE", "Squarespace", "hosting"},
		{"GODADDY", "GoDaddy", "hosting"},
	}
	for _, rule := range rules {
		if strings.Contains(u, rule.needle) {
			return rule.network, rule.role
		}
	}
	return "", ""
}

// IsNonPublic reports addresses that are not ordinary global unicast.
func IsNonPublic(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	switch {
	case v4[0] == 100 && v4[1]&0xc0 == 64: // 100.64.0.0/10
		return true
	case v4[0] == 198 && v4[1]&0xfe == 18: // 198.18.0.0/15
		return true
	case v4[0] == 192 && v4[1] == 0 && v4[2] == 2:
		return true
	case v4[0] == 198 && v4[1] == 51 && v4[2] == 100:
		return true
	case v4[0] == 203 && v4[1] == 0 && v4[2] == 113:
		return true
	default:
		return false
	}
}
