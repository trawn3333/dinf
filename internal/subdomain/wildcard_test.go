package subdomain

import "testing"

func TestMatch(t *testing.T) {
	if !Match([]string{"192.0.2.1"}, "", []string{"192.0.2.1"}, "") {
		t.Fatal("same ips")
	}
	if Match([]string{"192.0.2.1", "192.0.2.2"}, "", []string{"192.0.2.1"}, "") {
		t.Fatal("extra ip is real")
	}
	if Match(nil, "", []string{"192.0.2.1"}, "") {
		t.Fatal("empty is not a wildcard hit")
	}
	if !Match(nil, "park.example.net", nil, "park.example.net") {
		t.Fatal("cname wildcard")
	}
}

func TestWordlistRequired(t *testing.T) {
	have := map[string]bool{}
	for _, w := range Wordlist() {
		have[w] = true
	}
	for _, need := range []string{"www", "mail", "api", "dev", "staging", "vpn", "autodiscover"} {
		if !have[need] {
			t.Errorf("missing %s", need)
		}
	}
}
