package config

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestParseDefaults(t *testing.T) {
	cfg, err := Parse([]string{"example.com"}, "test", &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Domain != "example.com" || cfg.JSON || cfg.Quick || cfg.Timeout != 45*time.Second || cfg.Concurrency != 20 {
		t.Fatalf("%+v", cfg)
	}
	if cfg.Only != nil {
		t.Fatal("only")
	}
	if !cfg.Collect("web") || !cfg.Show("mail") {
		t.Fatal("full run")
	}
}

func TestParseQuickTimeout(t *testing.T) {
	cfg, err := Parse([]string{"--quick", "example.com"}, "test", &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Timeout != 25*time.Second {
		t.Fatalf("timeout %s", cfg.Timeout)
	}
	cfg, err = Parse([]string{"--quick", "--timeout", "5s", "example.com"}, "test", &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Timeout != 5*time.Second {
		t.Fatalf("explicit timeout %s", cfg.Timeout)
	}
}

func TestParseOnly(t *testing.T) {
	cfg, err := Parse([]string{"--only", "DNS, mail, rdap", "example.com"}, "test", &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Only["dns"] || !cfg.Only["mail"] || !cfg.Only["whois"] || cfg.Only["web"] {
		t.Fatalf("%v", cfg.Only)
	}
	if cfg.Collect("web") || !cfg.Show("dns") || cfg.Show("summary") {
		t.Fatal("section filter")
	}
	if _, err := Parse([]string{"--only", "nmap", "example.com"}, "test", &bytes.Buffer{}); err == nil {
		t.Fatal("expected error")
	}
}

func TestSummaryOnlyCollectsAll(t *testing.T) {
	cfg, err := Parse([]string{"--only", "summary", "example.com"}, "test", &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Collect("web") || !cfg.Collect("dns") || cfg.Show("web") || !cfg.Show("summary") {
		t.Fatalf("show/collect %+v", cfg.Only)
	}
	if !cfg.FullSummary() {
		t.Fatal("full summary")
	}
}

func TestRequireRootAlias(t *testing.T) {
	cfg, err := Parse([]string{"--privileged", "example.com"}, "test", &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.RequireRoot {
		t.Fatal("privileged")
	}
}

func TestHelp(t *testing.T) {
	var buf bytes.Buffer
	_, err := Parse([]string{"--help"}, "9.9.9", &buf)
	if !errors.Is(err, ErrHelp) {
		t.Fatal(err)
	}
	text := buf.String()
	for _, want := range []string{"CAP_NET_RAW", "sudo", "--json", "--require-root", "SYN", "SECURITYTRAILS_API_KEY"} {
		if !strings.Contains(text, want) {
			t.Errorf("help missing %q", want)
		}
	}
}

func TestResolvers(t *testing.T) {
	cfg, err := Parse([]string{"--resolvers", "1.1.1.1, 8.8.8.8:53", "example.com"}, "test", &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Resolvers) != 2 || cfg.Resolvers[0] != "1.1.1.1:53" || cfg.Resolvers[1] != "8.8.8.8:53" {
		t.Fatalf("%v", cfg.Resolvers)
	}
}
