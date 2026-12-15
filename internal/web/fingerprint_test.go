package web

import "testing"

func TestMatchStack(t *testing.T) {
	got := Match(Input{
		Headers: map[string]string{
			"server":       "nginx/1.24.0",
			"cf-ray":       "abc",
			"x-powered-by": "Next.js",
		},
		Body: `<html><script src="/wp-content/themes/a.js"></script><script src="https://cdn.shopify.com/x.js"></script>`,
	})
	want := map[string]string{
		"nginx":      "web-server",
		"Cloudflare": "cdn",
		"Next.js":    "framework",
		"WordPress":  "cms",
		"Shopify":    "cms",
	}
	if len(got) < len(want) {
		t.Fatalf("got %+v", got)
	}
	seen := map[string]string{}
	for _, tech := range got {
		seen[tech.Name] = tech.Category
	}
	for name, cat := range want {
		if seen[name] != cat {
			t.Errorf("%s category %q, want %q (all %+v)", name, seen[name], cat, got)
		}
	}
}

func TestMatchDoesNotGuessFromProse(t *testing.T) {
	got := Match(Input{Body: "we like wordpress and react and jquery a lot"})
	if len(got) != 0 {
		t.Fatalf("false positives %+v", got)
	}
}

func TestMatchGeneratorAndCookie(t *testing.T) {
	got := Match(Input{
		Generator: "WordPress 6.4.2",
		Cookies:   []string{"laravel_session", "session"},
		Headers:   map[string]string{"x-shopid": "1"},
	})
	names := map[string]bool{}
	for _, tech := range got {
		names[tech.Name] = true
	}
	for _, name := range []string{"WordPress", "Laravel", "Shopify"} {
		if !names[name] {
			t.Errorf("missing %s in %+v", name, got)
		}
	}
}

func TestLinkHeaderWordPress(t *testing.T) {
	got := Match(Input{Headers: map[string]string{"link": `<https://wordpress.org/wp-json/>; rel="https://api.w.org/"`}})
	if len(got) != 1 || got[0].Name != "WordPress" {
		t.Fatalf("%+v", got)
	}
}
