package mail

import (
	"strconv"
	"strings"

	"github.com/trawn3333/dinf/internal/model"
)

// ParseDMARCRecords parses the first v=DMARC1 TXT record.
func ParseDMARCRecords(txts []string) model.DMARC {
	var found []string
	for _, t := range txts {
		t = strings.TrimSpace(t)
		if strings.HasPrefix(strings.ToLower(t), "v=dmarc1") {
			found = append(found, t)
		}
	}
	if len(found) == 0 {
		return emptyDMARC()
	}
	out := parseDMARC(found[0])
	if len(found) > 1 {
		out.Valid = false
		out.Error = "multiple DMARC records"
		out.Warnings = append(out.Warnings, "multiple DMARC records")
	}
	return out
}

func emptyDMARC() model.DMARC {
	return model.DMARC{RUA: []string{}, RUF: []string{}, Warnings: []string{}}
}

func parseDMARC(record string) model.DMARC {
	out := emptyDMARC()
	out.Present = true
	out.Record = record
	tags := ParseTags(record)
	if !strings.EqualFold(tags["v"], "DMARC1") {
		out.Error = "record does not start with v=DMARC1"
		out.Warnings = append(out.Warnings, out.Error)
		return out
	}
	p := strings.ToLower(tags["p"])
	switch p {
	case "none", "quarantine", "reject":
		out.Valid = true
		out.Policy = p
	default:
		out.Error = "missing or invalid p="
		out.Warnings = append(out.Warnings, out.Error)
	}
	if sp := strings.ToLower(tags["sp"]); sp == "none" || sp == "quarantine" || sp == "reject" {
		out.SubPolicy = sp
	}
	if pct, ok := tags["pct"]; ok {
		n, err := strconv.Atoi(pct)
		if err != nil || n < 0 || n > 100 {
			out.Warnings = append(out.Warnings, "invalid pct")
		} else {
			out.Pct = &n
			if n < 100 {
				out.Warnings = append(out.Warnings, "pct is below 100")
			}
		}
	}
	out.RUA = splitList(tags["rua"])
	out.RUF = splitList(tags["ruf"])
	out.ADKIM = strings.ToLower(tags["adkim"])
	out.ASPF = strings.ToLower(tags["aspf"])
	if out.Valid && p == "none" {
		out.Warnings = append(out.Warnings, "policy is none")
	}
	if out.Valid && len(out.RUA) == 0 {
		out.Warnings = append(out.Warnings, "no rua address")
	}
	return out
}
