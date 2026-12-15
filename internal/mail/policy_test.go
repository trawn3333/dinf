package mail

import "testing"

func TestMTASTSAndPolicies(t *testing.T) {
	id, ok := ParseMTASTSTXT("v=STSv1; id=20240101")
	if !ok || id != "20240101" {
		t.Fatalf("id %q ok %v", id, ok)
	}
	if _, ok := ParseMTASTSTXT("v=spf1 -all"); ok {
		t.Fatal("spf is not mta-sts")
	}
	mode, mx, age := ParseMTASTSPolicy("version: STSv1\nmode: enforce\nmx: *.example.com\nmx: mail.example.com\nmax_age: 604800\n")
	if mode != "enforce" || age != 604800 || len(mx) != 2 {
		t.Fatalf("%s %v %d", mode, mx, age)
	}
	rpt := ParseTLSRPT("v=TLSRPTv1; rua=mailto:tls@example.com")
	if !rpt.Present || len(rpt.RUA) != 1 {
		t.Fatalf("%+v", rpt)
	}
	bimi := ParseBIMI("v=BIMI1; l=https://example.com/logo.svg; a=https://example.com/vmc.pem")
	if !bimi.Present || bimi.Location == "" || bimi.Authority == "" {
		t.Fatalf("%+v", bimi)
	}
}

func TestUsableDKIM(t *testing.T) {
	if UsableDKIM("v=DKIM1; p=") {
		t.Fatal("empty key")
	}
	if !UsableDKIM("v=DKIM1; k=rsa; p=MIIB") {
		t.Fatal("real key")
	}
	if !UsableDKIM("CNAME selector1.example.com") {
		t.Fatal("cname")
	}
}

func TestSoftware(t *testing.T) {
	if Software("220 mx.google.com ESMTP x123 gsmtp") != "Google" {
		t.Fatal("google")
	}
	if Software("220 mail.example.com ESMTP Postfix") != "Postfix" {
		t.Fatal("postfix")
	}
	if Software("220 something") != "" {
		t.Fatal("unknown")
	}
}

func TestTrimCode(t *testing.T) {
	if trimCode("250-STARTTLS") != "STARTTLS" {
		t.Fatal(trimCode("250-STARTTLS"))
	}
	if trimCode("220 mx ESMTP") != "mx ESMTP" {
		t.Fatal(trimCode("220 mx ESMTP"))
	}
}
