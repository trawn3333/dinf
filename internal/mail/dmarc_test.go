package mail

import "testing"

func TestParseDMARC(t *testing.T) {
	got := ParseDMARCRecords([]string{"v=DMARC1; p=reject; sp=quarantine; pct=100; rua=mailto:d@example.com,mailto:c@example.com; adkim=s; aspf=r"})
	if !got.Present || !got.Valid || got.Policy != "reject" || got.SubPolicy != "quarantine" {
		t.Fatalf("%+v", got)
	}
	if got.Pct == nil || *got.Pct != 100 {
		t.Fatalf("pct %+v", got.Pct)
	}
	if len(got.RUA) != 2 || got.ADKIM != "s" || got.ASPF != "r" {
		t.Fatalf("%+v", got)
	}
}

func TestParseDMARCNoneAndInvalid(t *testing.T) {
	none := ParseDMARCRecords([]string{"v=DMARC1; p=none; pct=50"})
	if none.Policy != "none" || !contains(none.Warnings, "policy is none") || !contains(none.Warnings, "pct") {
		t.Fatalf("%+v", none)
	}
	if none.RUA == nil || !contains(none.Warnings, "rua") {
		t.Fatalf("rua warnings %+v", none.Warnings)
	}
	bad := ParseDMARCRecords([]string{"v=DMARC1; rua=mailto:a@b.c"})
	if bad.Valid || bad.Error == "" {
		t.Fatalf("%+v", bad)
	}
	if ParseDMARCRecords(nil).Present {
		t.Fatal("absent")
	}
	multi := ParseDMARCRecords([]string{"v=DMARC1; p=reject", "v=DMARC1; p=none"})
	if multi.Valid {
		t.Fatal("multiple should be invalid")
	}
}
