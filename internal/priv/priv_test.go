package priv

import (
	"runtime"
	"strings"
	"testing"
)

func TestWarningsUnavailable(t *testing.T) {
	st := Status{ICMPMode: "unavailable"}
	w := Warnings(st)
	if len(w) != 1 {
		t.Fatalf("warnings: %+v", w)
	}
	msg := w[0].Message
	if !strings.Contains(msg, "sudo") || !strings.Contains(msg, "ICMP ping") {
		t.Fatalf("message %q", msg)
	}
	if runtime.GOOS == "linux" && !strings.Contains(msg, "CAP_NET_RAW") {
		t.Fatalf("linux message %q", msg)
	}
	sk := Skipped(st)
	if len(sk) != 2 {
		t.Fatalf("skipped %+v", sk)
	}
	err := RequireRootError(st)
	if !strings.Contains(err, "icmp_mode=unavailable") || !strings.Contains(err, "sudo") {
		t.Fatalf("require-root %q", err)
	}
}

func TestWarningsUnprivileged(t *testing.T) {
	st := Status{ICMPMode: "unprivileged"}
	w := Warnings(st)
	if len(w) != 1 || w[0].Code != "ttl_requires_raw" {
		t.Fatalf("%+v", w)
	}
	if !strings.Contains(w[0].Message, "TTL") || !strings.Contains(w[0].Message, "sudo") {
		t.Fatal(w[0].Message)
	}
	sk := Skipped(st)
	if len(sk) != 1 || sk[0].Check != "ttl_os_hint" {
		t.Fatalf("%+v", sk)
	}
}

func TestWarningsRaw(t *testing.T) {
	st := Status{ICMPMode: "raw", RawICMP: true, TTLObservable: true}
	if Warnings(st) != nil || Skipped(st) != nil {
		t.Fatal("raw mode should not warn")
	}
}
