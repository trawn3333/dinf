package normalize

import "testing"

func TestDomain(t *testing.T) {
	cases := []struct {
		in   string
		want string
		bad  bool
	}{
		{in: "Example.COM", want: "example.com"},
		{in: "example.com.", want: "example.com"},
		{in: "  example.com  ", want: "example.com"},
		{in: "https://example.com/path?q=1", want: "example.com"},
		{in: "http://example.com:8080/x", want: "example.com"},
		{in: "*.example.com", want: "example.com"},
		{in: "https://GitHub.com/foo", want: "github.com"},
		{in: "", bad: true},
		{in: "not a domain", bad: true},
		{in: "example", bad: true},
		{in: "192.0.2.1", bad: true},
		{in: "https://192.0.2.1/x", bad: true},
	}
	for _, tc := range cases {
		got, err := Domain(tc.in)
		if tc.bad {
			if err == nil {
				t.Errorf("Domain(%q) = %q, want error", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("Domain(%q) error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("Domain(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestDomainIDNA(t *testing.T) {
	got, err := Domain("https://münchen.de/path")
	if err != nil {
		t.Fatal(err)
	}
	if got != "xn--mnchen-3ya.de" {
		t.Fatalf("got %q", got)
	}
}

func TestUnder(t *testing.T) {
	if !Under("API.Example.com.", "example.com") {
		t.Fatal("subdomain")
	}
	if Under("example.com.evil.test", "example.com") {
		t.Fatal("suffix trick")
	}
	if !Under("example.com", "example.com") {
		t.Fatal("apex")
	}
}
