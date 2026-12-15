package infer

import "testing"

func TestSSH(t *testing.T) {
	g := SSH("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6")
	if !g.OK || g.Confidence != "high" || g.Guess != "Unix-like (Ubuntu)" {
		t.Fatalf("%+v", g)
	}
	g = SSH("SSH-2.0-OpenSSH_for_Windows_8.1")
	if g.Guess != "Windows" || g.Confidence != "high" {
		t.Fatalf("%+v", g)
	}
	g = SSH("SSH-2.0-OpenSSH_9.0")
	if g.Guess != "Unix-like" || g.Confidence != "low" {
		t.Fatalf("%+v", g)
	}
	if SSH("HTTP/1.1 200").OK {
		t.Fatal("not ssh")
	}
}

func TestServerHeader(t *testing.T) {
	g := ServerHeader("Microsoft-IIS/10.0")
	if g.Guess != "Windows" || g.Confidence != "medium" {
		t.Fatalf("%+v", g)
	}
	if ServerHeader("nginx/1.24.0").OK {
		t.Fatal("nginx alone is not an OS")
	}
	g = ServerHeader("Apache/2.4.52 (Ubuntu)")
	if g.Guess != "Unix-like (Ubuntu)" {
		t.Fatalf("%+v", g)
	}
}

func TestTTL(t *testing.T) {
	if g := TTL(52); g.Guess != "Linux/Unix" || g.Confidence != "low" {
		t.Fatalf("%+v", g)
	}
	if g := TTL(118); g.Guess != "Windows" {
		t.Fatalf("%+v", g)
	}
	if g := TTL(240); g.Guess != "network device" {
		t.Fatalf("%+v", g)
	}
	if TTL(0).OK || TTL(300).OK {
		t.Fatal("out of range")
	}
}
