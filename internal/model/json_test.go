package model

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestJSONOmitsTimestampsByDefault(t *testing.T) {
	rep := New("example.com", "test", time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC))
	rep.ElapsedMS = 1050
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, "queried_at") || strings.Contains(s, "elapsed_ms") {
		t.Fatalf("timestamps leaked: %s", s)
	}
	rep.Options.Timestamps = true
	b, err = json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	s = string(b)
	if !strings.Contains(s, `"queried_at"`) || !strings.Contains(s, `"elapsed_ms":1050`) {
		t.Fatalf("timestamps missing: %s", s)
	}
}
