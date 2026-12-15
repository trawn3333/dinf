package ipinfo

import (
	"net"
	"testing"
)

func TestParseOriginAndASN(t *testing.T) {
	asn, prefix, cc, reg, err := ParseOrigin(`"15169 | 8.8.8.0/24 | US | arin | 1992-12-01"`)
	if err != nil || asn != 15169 || prefix != "8.8.8.0/24" || cc != "US" || reg != "arin" {
		t.Fatalf("%d %s %s %s %v", asn, prefix, cc, reg, err)
	}
	name, country, err := ParseASN("15169 | US | arin | 2000-03-30 | GOOGLE - Google LLC, US")
	if err != nil || name != "GOOGLE - Google LLC, US" || country != "US" {
		t.Fatalf("%s %s %v", name, country, err)
	}
}

func TestFromAS(t *testing.T) {
	netw, role := FromAS("CLOUDFLARENET - Cloudflare, Inc.")
	if netw != "Cloudflare" || role != "cdn" {
		t.Fatalf("%s %s", netw, role)
	}
	netw, role = FromAS("AMAZON-02")
	if netw != "Amazon Web Services" || role != "hosting" {
		t.Fatalf("%s %s", netw, role)
	}
	netw, role = FromAS("HETZNER-DC")
	if netw != "Hetzner" || role != "hosting" {
		t.Fatalf("%s %s", netw, role)
	}
	if n, r := FromAS("EXAMPLE-AS"); n != "" || r != "" {
		t.Fatalf("unexpected %s %s", n, r)
	}
}

func TestIsNonPublic(t *testing.T) {
	if !IsNonPublic(net.ParseIP("10.1.2.3")) || !IsNonPublic(net.ParseIP("192.168.1.1")) || !IsNonPublic(net.ParseIP("100.64.0.1")) {
		t.Fatal("private")
	}
	if IsNonPublic(net.ParseIP("8.8.8.8")) || IsNonPublic(net.ParseIP("172.66.1.1")) {
		t.Fatal("public misclassified")
	}
}
