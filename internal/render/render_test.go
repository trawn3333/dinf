package render

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/trawn3333/dinf/internal/model"
)

func TestTextWarningAndJSON(t *testing.T) {
	rep := model.New("example.com", "test", time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC))
	rep.Warnings = []model.Warning{{
		Code:    "icmp_unavailable",
		Check:   "icmp_ping",
		Message: "ICMP ping and TTL-based OS hints were skipped. Re-run with sudo or CAP_NET_RAW.",
	}}
	rep.Summary = &model.Summary{
		Purpose:   "placeholder",
		Narrative: "example.com looks like a placeholder page.",
		Hosting:   []string{"DNS: Cloudflare"},
		Stack:     []string{},
		Findings:  []model.Finding{},
	}
	var buf bytes.Buffer
	Text(&buf, rep, false)
	out := buf.String()
	if strings.Contains(out, "\033") {
		t.Fatal("color leaked")
	}
	if !strings.Contains(out, "ICMP ping") || !strings.Contains(out, "placeholder") || !strings.Contains(out, "Summary") {
		t.Fatal(out)
	}
	buf.Reset()
	if err := JSON(&buf, rep); err != nil {
		t.Fatal(err)
	}
	js := buf.String()
	for _, key := range []string{`"schema_version"`, `"warnings"`, `"example.com"`, `"privileges"`} {
		if !strings.Contains(js, key) {
			t.Fatalf("json missing %s: %s", key, js)
		}
	}
}
