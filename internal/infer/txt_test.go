package infer

import "testing"

func TestServices(t *testing.T) {
	txts := []string{
		"v=spf1 -all",
		"google-site-verification=abc",
		"MS=ms12345",
		"facebook-domain-verification=zz",
		"atlassian-domain-verification=at",
		"stripe-verification=st",
		"apple-domain-verification=ap",
		"something-else=1",
	}
	got := Services(txts)
	want := map[string]bool{
		"Google Search Console": false,
		"Microsoft 365":         false,
		"Meta (Facebook)":       false,
		"Atlassian":             false,
		"Stripe":                false,
		"Apple":                 false,
	}
	for _, s := range got {
		if _, ok := want[s.Name]; ok {
			want[s.Name] = true
		} else {
			t.Errorf("unexpected %s", s.Name)
		}
		if s.Record == "" {
			t.Errorf("empty record for %s", s.Name)
		}
	}
	for name, ok := range want {
		if !ok {
			t.Errorf("missing %s in %+v", name, got)
		}
	}
	for _, s := range got {
		if s.Name == "Google Search Console" && s.Record != "google-site-verification=abc" {
			t.Fatalf("record leaked or changed: %q", s.Record)
		}
	}
}
