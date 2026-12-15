package web

import "testing"

func TestTitleAndGenerator(t *testing.T) {
	doc := `<html><head><title>  Example &amp; Domain </title><meta name="generator" content="WordPress 6.4.2"></head><body><p>Hello</p></body></html>`
	if Title(doc) != "Example & Domain" {
		t.Fatalf("title %q", Title(doc))
	}
	if Generator(doc) != "WordPress 6.4.2" {
		t.Fatalf("gen %q", Generator(doc))
	}
	ex := Excerpt(`<style>body{}</style><script>secret()</script><p>Hello there</p>`, 50)
	if ex != "Hello there" {
		t.Fatalf("excerpt %q", ex)
	}
}

func TestParseSetCookieDropsValue(t *testing.T) {
	c, ok := ParseSetCookie("session=super-secret; HttpOnly; Secure; SameSite=Lax")
	if !ok {
		t.Fatal("parse")
	}
	if c.Name != "session" || !c.HTTPOnly || !c.Secure || c.SameSite != "Lax" {
		t.Fatalf("%+v", c)
	}
}
