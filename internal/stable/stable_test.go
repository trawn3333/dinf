package stable

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestRoundMS(t *testing.T) {
	cases := []struct{ in, want int64 }{
		{0, 0},
		{-5, 0},
		{1, 0},
		{24, 0},
		{25, 50},
		{49, 50},
		{50, 50},
		{74, 50},
		{75, 100},
		{1000, 1000},
		{1024, 1000},
		{1040, 1050},
	}
	for _, tc := range cases {
		if got := RoundMS(tc.in); got != tc.want {
			t.Errorf("RoundMS(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestRetryThenSuccess(t *testing.T) {
	n := 0
	err := Do(context.Background(), func() error {
		n++
		if n < 3 {
			return errors.New("i/o timeout")
		}
		return nil
	})
	if err != nil || n != 3 {
		t.Fatalf("err %v tries %d", err, n)
	}
}

func TestNoRetryOnPermanent(t *testing.T) {
	n := 0
	err := Do(context.Background(), func() error {
		n++
		return errors.New("invalid name")
	})
	if err == nil || n != 1 {
		t.Fatalf("err %v tries %d", err, n)
	}
}

func TestRetryGivesUp(t *testing.T) {
	start := time.Now()
	n := 0
	err := Do(context.Background(), func() error {
		n++
		return fmt.Errorf("HTTP 503")
	})
	if err == nil || n != Attempts {
		t.Fatalf("err %v tries %d", err, n)
	}
	if time.Since(start) < 400*time.Millisecond {
		t.Fatal("expected backoff between retries")
	}
}

func TestOutcome(t *testing.T) {
	if got := Outcome(errors.New("timeout"), 0); got != "failed" {
		t.Fatal(got)
	}
	if got := Outcome(nil, 0); got != "empty" {
		t.Fatal(got)
	}
	if got := Outcome(nil, 2); got != "ok" {
		t.Fatal(got)
	}
}

func TestSanitizeError(t *testing.T) {
	in := "read tcp 172.30.0.2:41948->108.162.192.162:53: read: connection reset by peer"
	got := SanitizeError(in)
	want := "read tcp 108.162.192.162:53: read: connection reset by peer"
	if got != want {
		t.Fatalf("%q", got)
	}
	again := SanitizeError("read tcp 172.30.0.2:59570->108.162.192.162:53: read: connection reset by peer")
	if again != got {
		t.Fatalf("not stable: %q vs %q", again, got)
	}
}

// Outcome is the status a finished lookup should report.
func Outcome(err error, n int) string {
	if err != nil {
		return "failed"
	}
	if n == 0 {
		return "empty"
	}
	return "ok"
}
