// Package textutil holds small string helpers used by probes and the renderer.
package textutil

import (
	"strings"
	"unicode/utf8"
)

// Clip shortens s to at most n runes and reports whether it truncated.
func Clip(s string, n int) (string, bool) {
	if n <= 0 {
		return "", s != ""
	}
	if utf8.RuneCountInString(s) <= n {
		return s, false
	}
	r := []rune(s)
	return string(r[:n]) + "…", true
}

// Collapse turns any run of whitespace into a single space and trims.
func Collapse(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// OneLine collapses whitespace and clips.
func OneLine(s string, n int) string {
	out, _ := Clip(Collapse(s), n)
	return out
}

// Dedup lowercases, trims, and drops empty duplicates, preserving order.
func Dedup(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
