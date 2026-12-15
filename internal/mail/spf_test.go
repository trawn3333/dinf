package mail

import "testing"

func TestParseSPF(t *testing.T) {
	got := ParseSPFRecords([]string{"v=spf1 include:_spf.google.com ip4:192.0.2.0/24 ~all"})
	if !got.Present || !got.Valid || !got.HasAll || got.All != "softfail" {
		t.Fatalf("%+v", got)
	}
	if len(got.Includes) != 1 || got.Includes[0] != "_spf.google.com" {
		t.Fatalf("includes %+v", got.Includes)
	}
	if got.DNSLookups != 1 {
		t.Fatalf("lookups %d", got.DNSLookups)
	}
	foundIP4 := false
	for _, m := range got.Mechanisms {
		if m.Type == "ip4" && m.Value == "192.0.2.0/24" && m.Qualifier == "pass" {
			foundIP4 = true
		}
	}
	if !foundIP4 {
		t.Fatalf("mechanisms %+v", got.Mechanisms)
	}
}

func TestParseSPFPlusAll(t *testing.T) {
	got := ParseSPFRecords([]string{"v=spf1 +all"})
	if !got.Valid || got.All != "pass" {
		t.Fatalf("%+v", got)
	}
	if len(got.Warnings) == 0 || !contains(got.Warnings, "+all") {
		t.Fatalf("warnings %+v", got.Warnings)
	}
}

func TestParseSPFRedirectAndLookups(t *testing.T) {
	got := ParseSPFRecords([]string{"v=spf1 redirect=_spf.example.com"})
	if got.Redirect != "_spf.example.com" || got.HasAll {
		t.Fatalf("%+v", got)
	}
	rec := "v=spf1"
	for i := 0; i < 11; i++ {
		rec += " include:i" + itoa(i) + ".example.com"
	}
	got = ParseSPFRecords([]string{rec})
	if got.DNSLookups != 11 {
		t.Fatalf("lookups %d", got.DNSLookups)
	}
	if !contains(got.Warnings, "10 DNS") {
		t.Fatalf("warnings %+v", got.Warnings)
	}
}

func TestParseSPFInvalidAndMultiple(t *testing.T) {
	if ParseSPFRecords(nil).Present {
		t.Fatal("empty should be absent")
	}
	bad := ParseSPFRecords([]string{"google-site-verification=abc"})
	if bad.Present {
		t.Fatal("verification txt is not spf")
	}
	multi := ParseSPFRecords([]string{"v=spf1 -all", "v=spf1 ~all"})
	if multi.Valid || multi.Error == "" {
		t.Fatalf("%+v", multi)
	}
	plain := ParseSPFRecords([]string{"v=spf1"})
	if !plain.Present || plain.HasAll || !contains(plain.Warnings, "no all") {
		t.Fatalf("%+v", plain)
	}
}

func contains(ss []string, sub string) bool {
	for _, s := range ss {
		if len(s) >= len(sub) && (s == sub || len(sub) > 0 && containsStr(s, sub)) {
			return true
		}
	}
	return false
}

func containsStr(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && (s == sub || len(s) > 0 && indexOf(s, sub) >= 0))
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
