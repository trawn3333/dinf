package mail

import (
	"strings"

	"github.com/trawn3333/dinf/internal/model"
	"github.com/trawn3333/dinf/internal/normalize"
)

// ParseSPFRecords finds v=spf1 TXT strings and parses the first one.
// More than one SPF record is invalid.
func ParseSPFRecords(txts []string) model.SPF {
	var found []string
	for _, t := range txts {
		t = strings.TrimSpace(t)
		if strings.HasPrefix(strings.ToLower(t), "v=spf1") {
			found = append(found, t)
		}
	}
	if len(found) == 0 {
		return emptySPF()
	}
	out := parseSPF(found[0])
	out.Records = found
	if len(found) > 1 {
		out.Valid = false
		out.Error = "multiple SPF records"
		out.Warnings = append(out.Warnings, "multiple SPF records")
	}
	return out
}

func emptySPF() model.SPF {
	return model.SPF{
		Records:        []string{},
		Mechanisms:     []model.Mechanism{},
		Includes:       []string{},
		IncludeRecords: []model.Include{},
		Warnings:       []string{},
	}
}

func parseSPF(record string) model.SPF {
	out := emptySPF()
	out.Present = true
	out.Records = []string{record}
	parts := strings.Fields(record)
	if len(parts) == 0 || !strings.EqualFold(parts[0], "v=spf1") {
		out.Valid = false
		out.Error = "record does not start with v=spf1"
		out.Warnings = append(out.Warnings, out.Error)
		return out
	}
	out.Valid = true
	lookups := 0
	for _, raw := range parts[1:] {
		qual, body := splitQualifier(raw)
		typ, val, ok := splitMech(body)
		if !ok {
			out.Warnings = append(out.Warnings, "ignored "+raw)
			continue
		}
		if isDomainMech(typ) {
			val = normalize.Host(val)
		}
		out.Mechanisms = append(out.Mechanisms, model.Mechanism{Qualifier: qual, Type: typ, Value: val})
		switch typ {
		case "all":
			out.HasAll = true
			out.All = qual
			if qual == "pass" {
				out.Warnings = append(out.Warnings, "+all allows any host to send mail")
			}
		case "include":
			if val != "" {
				out.Includes = append(out.Includes, val)
			}
			lookups++
		case "a", "mx", "exists", "ptr", "redirect":
			lookups++
			if typ == "redirect" {
				out.Redirect = val
			}
			if typ == "ptr" {
				out.Warnings = append(out.Warnings, "ptr mechanism is discouraged")
			}
		}
	}
	if !out.HasAll && out.Redirect == "" {
		out.Warnings = append(out.Warnings, "no all or redirect mechanism")
	}
	out.DNSLookups = lookups
	if lookups > 10 {
		out.Warnings = append(out.Warnings, "more than 10 DNS lookups in the top-level record")
	}
	return out
}

func splitQualifier(p string) (qual, body string) {
	if p == "" {
		return "pass", p
	}
	switch p[0] {
	case '+':
		return "pass", p[1:]
	case '-':
		return "fail", p[1:]
	case '~':
		return "softfail", p[1:]
	case '?':
		return "neutral", p[1:]
	default:
		return "pass", p
	}
}

func splitMech(p string) (typ, val string, ok bool) {
	if p == "" {
		return "", "", false
	}
	if strings.Contains(p, "=") {
		k, v, found := strings.Cut(p, "=")
		if !found || k == "" {
			return "", "", false
		}
		return strings.ToLower(k), v, true
	}
	if i := strings.IndexByte(p, ':'); i >= 0 {
		return strings.ToLower(p[:i]), p[i+1:], true
	}
	if i := strings.IndexByte(p, '/'); i >= 0 {
		return strings.ToLower(p[:i]), p[i:], true
	}
	return strings.ToLower(p), "", true
}

func isDomainMech(typ string) bool {
	switch typ {
	case "include", "a", "mx", "exists", "ptr", "redirect":
		return true
	default:
		return false
	}
}
