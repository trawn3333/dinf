package dnsx

import "testing"

func TestDNSProvider(t *testing.T) {
	cases := []struct {
		hosts []string
		name  string
		conf  string
	}{
		{hosts: []string{"hera.ns.cloudflare.com", "elliott.ns.cloudflare.com"}, name: "Cloudflare", conf: "high"},
		{hosts: []string{"ns-123.awsdns-45.com", "ns-9.awsdns-1.net"}, name: "Amazon Route 53", conf: "high"},
		{hosts: []string{"ns1-01.azure-dns.com", "ns2-01.azure-dns.net"}, name: "Azure DNS", conf: "high"},
		{hosts: []string{"ns47.domaincontrol.com"}, name: "GoDaddy", conf: "high"},
		{hosts: []string{"dns1.registrar-servers.com"}, name: "Namecheap", conf: "high"},
		{hosts: []string{"dns1.p08.nsone.net", "ns-1283.awsdns-32.org"}, name: "Amazon Route 53, NS1", conf: "medium"},
		{hosts: []string{"ns1.wordpress.org", "ns2.wordpress.org"}, name: "Automattic", conf: "high"},
		{hosts: []string{"ns1.example.net"}, name: "unknown", conf: "low"},
		{hosts: nil, name: "unknown", conf: "low"},
	}
	for _, tc := range cases {
		got := DNSProvider(tc.hosts)
		if got.Name != tc.name || got.Confidence != tc.conf {
			t.Errorf("DNSProvider(%v) = %s/%s, want %s/%s", tc.hosts, got.Name, got.Confidence, tc.name, tc.conf)
		}
	}
}

func TestMatchDNSDoesNotFalseSuffix(t *testing.T) {
	if matchDNS("notcloudflare.com.evil.test") != "" {
		t.Fatal("unrelated name matched")
	}
	if matchDNS("ns1.ns.cloudflare.com.attacker.test") != "" {
		t.Fatal("embedded suffix matched")
	}
}
