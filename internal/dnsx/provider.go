package dnsx

import (
	"sort"
	"strings"

	"github.com/trawn3333/dinf/internal/model"
	"github.com/trawn3333/dinf/internal/normalize"
)

// dnsRule matches a nameserver hostname. A pattern starting with '.' is a suffix.
// Other patterns are substrings (awsdns- sits in the middle of the name).
type dnsRule struct {
	Pattern string
	Name    string
}

var dnsRules = []dnsRule{
	{".ns.cloudflare.com", "Cloudflare"},
	{"awsdns-", "Amazon Route 53"},
	{".azure-dns.com", "Azure DNS"},
	{".azure-dns.net", "Azure DNS"},
	{".azure-dns.org", "Azure DNS"},
	{".azure-dns.info", "Azure DNS"},
	{".domaincontrol.com", "GoDaddy"},
	{".googledomains.com", "Google Cloud DNS"},
	{".registrar-servers.com", "Namecheap"},
	{".namecheaphosting.com", "Namecheap"},
	{".nsone.net", "NS1"},
	{".dnsimple.com", "DNSimple"},
	{".digitalocean.com", "DigitalOcean"},
	{".vercel-dns.com", "Vercel"},
	{".squarespacedns.com", "Squarespace"},
	{".wixdns.net", "Wix"},
	{".hetzner.com", "Hetzner"},
	{".hetzner.de", "Hetzner"},
	{".your-server.de", "Hetzner"},
	{".linode.com", "Akamai (Linode)"},
	{".ultradns.com", "UltraDNS"},
	{".ultradns.net", "UltraDNS"},
	{".ultradns.org", "UltraDNS"},
	{".ultradns.biz", "UltraDNS"},
	{".dynect.net", "Oracle Dyn"},
	{".gandi.net", "Gandi"},
	{".hover.com", "Hover"},
	{".porkbun.com", "Porkbun"},
	{".dnsmadeeasy.com", "DNS Made Easy"},
	{".akam.net", "Akamai"},
	{".akamaidns.net", "Akamai"},
	{".worldnic.com", "Network Solutions"},
	{".namebrightdns.com", "NameBright"},
	{".dnsowl.com", "DNSOwl"},
	{".he.net", "Hurricane Electric"},
	{".afraid.org", "FreeDNS"},
	{".zoneedit.com", "ZoneEdit"},
	{".easydns.net", "easyDNS"},
	{".easydns.com", "easyDNS"},
	{".dreamhost.com", "DreamHost"},
	{".siteground.net", "SiteGround"},
	{".siteground.biz", "SiteGround"},
	{".siteground.eu", "SiteGround"},
	{".bluehost.com", "Bluehost"},
	{".hostgator.com", "HostGator"},
	{".ui-dns.com", "IONOS"},
	{".ui-dns.org", "IONOS"},
	{".ui-dns.biz", "IONOS"},
	{".ui-dns.de", "IONOS"},
	{".ionos.com", "IONOS"},
	{".cloudns.net", "ClouDNS"},
	{".alidns.com", "Alibaba Cloud DNS"},
	{".hichina.com", "Alibaba Cloud DNS"},
	{".huaweicloud-dns.com", "Huawei Cloud DNS"},
	{".huaweicloud-dns.net", "Huawei Cloud DNS"},
	{".reg.ru", "REG.RU"},
	{".yandex.net", "Yandex"},
	{".yandex.ru", "Yandex"},
	{".timeweb.ru", "Timeweb"},
	{".beget.com", "Beget"},
	{".dnspod.net", "DNSPod"},
	{".ns.cloudflare.com", "Cloudflare"},
	{".cloudflare.com", "Cloudflare"},
	{".wordpress.org", "Automattic"},
	{".automattic.com", "Automattic"},
}

func matchDNS(host string) string {
	host = normalize.Host(host)
	for _, rule := range dnsRules {
		pat := strings.ToLower(rule.Pattern)
		if strings.HasPrefix(pat, ".") {
			if host == pat[1:] || strings.HasSuffix(host, pat) {
				return rule.Name
			}
			continue
		}
		if strings.Contains(host, pat) {
			return rule.Name
		}
	}
	return ""
}

// DNSProvider infers who hosts DNS from nameserver hostnames.
func DNSProvider(hosts []string) model.Inference {
	clean := make([]string, 0, len(hosts))
	for _, h := range hosts {
		h = normalize.Host(h)
		if h != "" {
			clean = append(clean, h)
		}
	}
	ev := strings.Join(clean, ", ")
	if len(clean) == 0 {
		return model.Inference{Name: "unknown", Confidence: "low", Evidence: "no NS records"}
	}
	seen := map[string]struct{}{}
	var order []string
	unknown := 0
	for _, h := range clean {
		name := matchDNS(h)
		if name == "" {
			unknown++
			continue
		}
		if _, ok := seen[name]; !ok {
			order = append(order, name)
			seen[name] = struct{}{}
		}
	}
	sort.Strings(order)
	switch {
	case len(order) == 0:
		return model.Inference{Name: "unknown", Confidence: "low", Evidence: ev}
	case len(order) == 1 && unknown == 0:
		return model.Inference{Name: order[0], Confidence: "high", Evidence: ev}
	default:
		label := strings.Join(order, ", ")
		if unknown > 0 {
			label += ", unrecognized"
		}
		return model.Inference{Name: label, Confidence: "medium", Evidence: ev}
	}
}
