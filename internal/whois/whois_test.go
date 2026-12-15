package whois

import "testing"

func TestParseWHOIS(t *testing.T) {
	raw := `
% IANA WHOIS server
refer: whois.verisign-grs.com

Registrar: Example Registrar, Inc.
Creation Date: 1995-08-14T04:00:00Z
Registry Expiry Date: 2027-08-13T04:00:00Z
Updated Date: 2026-08-14T08:01:43Z
Name Server: A.IANA-SERVERS.NET
Name Server: B.IANA-SERVERS.NET
Domain Status: clientTransferProhibited https://icann.org/epp
`
	got, refer := ParseWHOIS(raw)
	if refer != "whois.verisign-grs.com" {
		t.Fatalf("refer %q", refer)
	}
	if got.Registrar != "Example Registrar, Inc." || got.Created == "" || got.Expires == "" {
		t.Fatalf("%+v", got)
	}
	if len(got.Nameservers) != 2 || got.Nameservers[0] != "a.iana-servers.net" {
		t.Fatalf("ns %+v", got.Nameservers)
	}
	if len(got.Status) != 1 || got.Status[0] != "clientTransferProhibited" {
		t.Fatalf("status %+v", got.Status)
	}
}

func TestVcard(t *testing.T) {
	raw := []byte(`["vcard",[["version",{},"text","4.0"],["fn",{},"text","RESERVED-IANA"]]]`)
	if vcardFN(raw) != "RESERVED-IANA" {
		t.Fatalf("%q", vcardFN(raw))
	}
}
