package enrich

import "testing"

func TestScrub(t *testing.T) {
	msg := Scrub("GET https://api.example/?key=sekret failed", "sekret")
	if msg != "GET https://api.example/?key=REDACTED failed" {
		t.Fatal(msg)
	}
	if Scrub("plain", "") != "plain" {
		t.Fatal("empty key")
	}
}
