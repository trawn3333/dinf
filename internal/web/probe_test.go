package web

import "testing"

func TestResolveRef(t *testing.T) {
	if got := resolveRef("https://example.com/a/b", "/x"); got != "https://example.com/x" {
		t.Fatal(got)
	}
	if got := resolveRef("https://example.com/a/b", "c"); got != "https://example.com/a/c" {
		t.Fatal(got)
	}
	if got := resolveRef("https://example.com/", "https://other.example/z"); got != "https://other.example/z" {
		t.Fatal(got)
	}
	if got := resolveRef("https://example.com/a", "//cdn.example/x"); got != "https://cdn.example/x" {
		t.Fatal(got)
	}
}
