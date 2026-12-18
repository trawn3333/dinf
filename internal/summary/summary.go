// Package summary writes the plain-English picture of a domain.
package summary

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/trawn3333/dinf/internal/model"
	"github.com/trawn3333/dinf/internal/normalize"
)

// Build classifies the domain and lists notable findings.
func Build(r *model.Report, now time.Time) model.Summary {
	if r == nil {
		return model.Summary{Purpose: "unknown", Narrative: "No data was collected.", Hosting: []string{}, Stack: []string{}, Findings: []model.Finding{}}
	}
	findings := findings(r, now)
	purpose := classify(r)
	hosting := hosting(r)
	stack := stack(r)
	return model.Summary{
		Purpose:   purpose,
		Narrative: narrate(r, purpose, findings),
		Hosting:   hosting,
		Stack:     stack,
		Findings:  findings,
	}
}

func classify(r *model.Report) string {
	title, excerpt := webText(r)
	blob := strings.ToLower(title + " " + excerpt)
	switch {
	case strings.Contains(blob, "example domain") || strings.Contains(blob, "illustrative examples"):
		return "placeholder"
	case parked(blob):
		return "parked"
	case redirected(r):
		return "redirect"
	case hasTech(r, "Shopify"):
		return "ecommerce"
	case hasTech(r, "WooCommerce") && looksLikeStore(blob):
		return "ecommerce"
	case hasCategory(r, "cms"):
		return "marketing_site"
	case appLike(r):
		return "web_application"
	case webOK(r):
		return "marketing_site"
	case realMX(r) && !webOK(r):
		return "mail_only"
	default:
		return "unknown"
	}
}

func looksLikeStore(blob string) bool {
	for _, s := range []string{"shop", "store", "cart", "checkout"} {
		if strings.Contains(blob, s) {
			return true
		}
	}
	return false
}

func parked(blob string) bool {
	for _, s := range []string{"domain is for sale", "buy this domain", "this domain is parked", "parked free", "sedo.com", "afternic", "hugedomains", "dan.com"} {
		if strings.Contains(blob, s) {
			return true
		}
	}
	return false
}

func redirected(r *model.Report) bool {
	if len(r.Web) == 0 {
		return false
	}
	w := r.Web[0]
	if w.Status < 300 || w.Status >= 400 && len(w.Redirects) == 0 {
		if w.FinalURL == "" {
			return false
		}
	}
	final := hostOfURL(w.FinalURL)
	if final == "" || normalize.Under(final, r.Domain) {
		return false
	}
	return w.Status >= 300 && w.Status < 400 || len(w.Redirects) > 0
}

func appLike(r *model.Report) bool {
	if hasTech(r, "Next.js", "Nuxt", "Remix", "SvelteKit", "Angular", "Express", "Django", "Laravel") {
		return true
	}
	if r.Subdomains == nil {
		return false
	}
	for _, n := range r.Subdomains.Names {
		if !n.Resolved || n.WildcardMatch {
			continue
		}
		switch normalize.Label(n.Name) {
		case "api", "app", "dashboard", "portal":
			return true
		}
	}
	return false
}

func webOK(r *model.Report) bool {
	for _, w := range r.Web {
		if w.Status >= 200 && w.Status < 400 && w.Error == "" {
			return true
		}
	}
	return false
}

func realMX(r *model.Report) bool {
	if r.Mail == nil || r.Mail.NullMX {
		return false
	}
	for _, mx := range r.Mail.MX {
		if !mx.Null && mx.Host != "" && mx.Host != "." {
			return true
		}
	}
	return false
}

func findings(r *model.Report, now time.Time) []model.Finding {
	var out []model.Finding
	if r.DNS != nil && (r.DNS.AXFR.Status == "allowed" || r.DNS.AXFR.Status == "mixed") {
		out = append(out, model.Finding{Severity: "high", Title: "Zone transfer is allowed", Detail: "At least one authoritative nameserver accepted AXFR. The record contents were not stored."})
	}
	if r.DNS != nil && !r.DNS.DNSSEC.Signed && r.DNS.DNSSEC.DSStatus != model.StatusFailed && r.DNS.DNSSEC.DNSKEYStatus != model.StatusFailed {
		out = append(out, model.Finding{Severity: "info", Title: "DNSSEC not detected", Detail: "No DS, DNSKEY, or RRSIG was returned for this name."})
	}
	if r.Subdomains != nil && r.Subdomains.Wildcard {
		out = append(out, model.Finding{Severity: "info", Title: "Wildcard DNS is enabled", Detail: "Names that only matched the wildcard were left out of the host list."})
	}
	out = append(out, mailFindings(r)...)
	out = append(out, tlsFindings(r, now)...)
	out = append(out, webFindings(r)...)
	out = append(out, ipFindings(r)...)
	out = append(out, sensitiveNames(r)...)
	out = append(out, expiryFinding(r, now)...)
	sort.SliceStable(out, func(i, j int) bool {
		if sevRank(out[i].Severity) == sevRank(out[j].Severity) {
			return out[i].Title < out[j].Title
		}
		return sevRank(out[i].Severity) < sevRank(out[j].Severity)
	})
	if len(out) > 24 {
		out = out[:24]
	}
	return out
}

func mailFindings(r *model.Report) []model.Finding {
	if r.Mail == nil {
		return nil
	}
	var out []model.Finding
	live := realMX(r)
	if live {
		switch {
		case !r.Mail.SPF.Present:
			out = append(out, model.Finding{Severity: "medium", Title: "No SPF record", Detail: "MX records are published and no v=spf1 TXT record was found."})
		case r.Mail.SPF.All == "pass":
			out = append(out, model.Finding{Severity: "high", Title: "SPF +all allows any sender", Detail: "The SPF record ends in +all, so any host is authorized to send mail for this domain."})
		case !r.Mail.SPF.HasAll && r.Mail.SPF.Redirect == "":
			out = append(out, model.Finding{Severity: "low", Title: "SPF has no all or redirect", Detail: "Receivers may treat the record as neutral when it matches nothing."})
		case r.Mail.SPF.All == "fail" && len(r.Mail.SPF.Includes) == 0 && !spfHasNetwork(r.Mail.SPF):
			out = append(out, model.Finding{Severity: "low", Title: "SPF -all with no sending mechanisms", Detail: "SPF fails every sender, while MX hosts are published for inbound mail."})
		}
		if strings.Contains(r.Mail.SPF.Error, "multiple") {
			out = append(out, model.Finding{Severity: "medium", Title: "Multiple SPF records", Detail: "More than one v=spf1 TXT record is published, which is a permanent error."})
		}
		if !r.Mail.DMARC.Present {
			out = append(out, model.Finding{Severity: "medium", Title: "No DMARC record", Detail: "There is no _dmarc TXT record, so receivers have no domain policy."})
		} else if r.Mail.DMARC.Policy == "none" {
			out = append(out, model.Finding{Severity: "low", Title: "DMARC policy is none", Detail: "DMARC is published in monitoring mode and does not ask receivers to quarantine or reject."})
		}
		if len(r.Mail.DKIM.Records) == 0 {
			out = append(out, model.Finding{Severity: "info", Title: "No DKIM at common selectors", Detail: "None of the usual selectors published a key. A custom selector would not appear here."})
		}
	} else if r.Mail.SPF.Present && r.Mail.SPF.All == "pass" {
		out = append(out, model.Finding{Severity: "high", Title: "SPF +all allows any sender", Detail: "The SPF record ends in +all."})
	}
	return out
}

func tlsFindings(r *model.Report, now time.Time) []model.Finding {
	var out []model.Finding
	for _, cert := range r.TLS {
		if cert.Error != "" && cert.NotAfter == "" {
			continue
		}
		if cert.SelfSigned {
			out = append(out, model.Finding{Severity: "medium", Title: "Self-signed certificate on " + cert.Host, Detail: "The leaf certificate is signed by itself."})
		} else if cert.VerifyError != "" {
			out = append(out, model.Finding{Severity: "medium", Title: "Certificate did not verify for " + cert.Host, Detail: cert.VerifyError})
		}
		if cert.NotAfter == "" {
			continue
		}
		exp, err := parseTime(cert.NotAfter)
		if err != nil {
			continue
		}
		days := int(exp.Sub(now).Hours() / 24)
		switch {
		case days < 0:
			out = append(out, model.Finding{Severity: "high", Title: "Certificate expired on " + cert.Host, Detail: "Not after " + cert.NotAfter + "."})
		case days < 14:
			out = append(out, model.Finding{Severity: "high", Title: "Certificate expires soon on " + cert.Host, Detail: fmt.Sprintf("Not after %s (%d days).", cert.NotAfter, days)})
		case days < 30:
			out = append(out, model.Finding{Severity: "medium", Title: "Certificate expires within 30 days on " + cert.Host, Detail: fmt.Sprintf("Not after %s (%d days).", cert.NotAfter, days)})
		}
	}
	return out
}

func webFindings(r *model.Report) []model.Finding {
	var apex *model.Web
	for i := range r.Web {
		if r.Web[i].Host == r.Domain || apex == nil {
			apex = &r.Web[i]
			if r.Web[i].Host == r.Domain {
				break
			}
		}
	}
	if apex == nil || apex.Status == 0 {
		return nil
	}
	var out []model.Finding
	if apex.Downgraded {
		out = append(out, model.Finding{Severity: "medium", Title: "HTTPS redirects to HTTP", Detail: "A redirect leaves HTTPS for an unencrypted URL."})
	}
	if !strings.HasPrefix(apex.FinalURL, "https://") && !strings.HasPrefix(apex.URL, "https://") {
		return out
	}
	if h, ok := apex.SecurityHeaders["strict-transport-security"]; ok && !h.Present {
		out = append(out, model.Finding{Severity: "low", Title: "HSTS is not set", Detail: "The HTTPS response has no Strict-Transport-Security header."})
	}
	if h, ok := apex.SecurityHeaders["x-content-type-options"]; ok && !h.Present {
		out = append(out, model.Finding{Severity: "low", Title: "X-Content-Type-Options is not set", Detail: "The response does not send nosniff."})
	}
	csp := apex.SecurityHeaders["content-security-policy"]
	xfo := apex.SecurityHeaders["x-frame-options"]
	if ok := xfo.Present || strings.Contains(strings.ToLower(csp.Value), "frame-ancestors"); !ok && (xfo.Present || csp.Present || len(apex.SecurityHeaders) > 0) {
		if !xfo.Present && !strings.Contains(strings.ToLower(csp.Value), "frame-ancestors") {
			out = append(out, model.Finding{Severity: "low", Title: "No clickjacking control", Detail: "Neither X-Frame-Options nor a CSP frame-ancestors directive was set."})
		}
	}
	if !csp.Present {
		out = append(out, model.Finding{Severity: "info", Title: "No Content-Security-Policy", Detail: "The homepage response did not include a Content-Security-Policy header."})
	}
	return out
}

func ipFindings(r *model.Report) []model.Finding {
	var out []model.Finding
	for _, h := range r.Hosts {
		if h.Name != r.Domain && h.Role != "apex" {
			continue
		}
		for _, ip := range h.IPs {
			if ip.Private {
				out = append(out, model.Finding{Severity: "medium", Title: "Apex resolves to a non-public address", Detail: ip.Address + " is private, shared, or documentation space."})
				return out
			}
		}
	}
	return out
}

func sensitiveNames(r *model.Report) []model.Finding {
	if r.Subdomains == nil {
		return nil
	}
	hot := map[string]bool{
		"admin": true, "vpn": true, "staging": true, "dev": true, "test": true,
		"jenkins": true, "grafana": true, "kibana": true, "backup": true,
		"internal": true, "intranet": true, "cpanel": true, "webmail": true,
	}
	var names []string
	for _, n := range r.Subdomains.Names {
		if !n.Resolved || n.WildcardMatch {
			continue
		}
		if hot[normalize.Label(n.Name)] {
			names = append(names, n.Name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	sort.Strings(names)
	if len(names) > 8 {
		names = names[:8]
	}
	return []model.Finding{{
		Severity: "info",
		Title:    "Sensitive-looking hostnames resolve",
		Detail:   strings.Join(names, ", "),
	}}
}

func expiryFinding(r *model.Report, now time.Time) []model.Finding {
	if r.RDAP == nil || r.RDAP.Expires == "" {
		return nil
	}
	exp, err := parseTime(r.RDAP.Expires)
	if err != nil {
		return nil
	}
	days := int(exp.Sub(now).Hours() / 24)
	switch {
	case days < 0:
		return []model.Finding{{Severity: "high", Title: "Domain registration has expired", Detail: "Expiration " + r.RDAP.Expires + "."}}
	case days < 14:
		return []model.Finding{{Severity: "high", Title: "Domain registration expires soon", Detail: fmt.Sprintf("Expiration %s (%d days).", r.RDAP.Expires, days)}}
	case days < 30:
		return []model.Finding{{Severity: "medium", Title: "Domain registration expires within 30 days", Detail: fmt.Sprintf("Expiration %s (%d days).", r.RDAP.Expires, days)}}
	default:
		return nil
	}
}

func hosting(r *model.Report) []string {
	var out []string
	if r.DNS != nil && r.DNS.Provider.Name != "" && r.DNS.Provider.Name != "unknown" {
		out = append(out, "DNS: "+r.DNS.Provider.Name)
	}
	seen := map[string]struct{}{}
	for _, h := range r.Hosts {
		for _, ip := range h.IPs {
			if ip.Network == "" {
				continue
			}
			line := ip.NetworkRole + ": " + ip.Network
			if ip.NetworkRole == "" {
				line = ip.Network
			}
			if _, ok := seen[line]; ok {
				continue
			}
			seen[line] = struct{}{}
			out = append(out, line)
		}
	}
	if r.Mail != nil && r.Mail.Provider.Name != "" && r.Mail.Provider.Name != "none" && r.Mail.Provider.Name != "unknown" {
		out = append(out, "Mail: "+r.Mail.Provider.Name)
	}
	if out == nil {
		return []string{}
	}
	return out
}

func stack(r *model.Report) []string {
	want := map[string]bool{"cms": true, "framework": true, "language": true, "web-server": true, "cdn": true, "waf": true, "paas": true, "hosting": true, "javascript": true}
	seen := map[string]struct{}{}
	var out []string
	for _, w := range apexPages(r) {
		for _, t := range w.Technologies {
			if !want[t.Category] {
				continue
			}
			if _, ok := seen[t.Name]; ok {
				continue
			}
			seen[t.Name] = struct{}{}
			out = append(out, t.Name)
		}
	}
	if out == nil {
		return []string{}
	}
	if len(out) > 12 {
		out = out[:12]
	}
	return out
}

func narrate(r *model.Report, purpose string, findings []model.Finding) string {
	var b strings.Builder
	if r.Options.Quick {
		b.WriteString("Quick scan. ")
	}
	b.WriteString(r.Domain)
	b.WriteString(" looks like ")
	b.WriteString(purposePhrase(purpose, r))
	b.WriteString(". ")
	if r.DNS != nil {
		if r.DNS.Provider.Name != "" && r.DNS.Provider.Name != "unknown" {
			fmt.Fprintf(&b, "DNS is hosted by %s. ", r.DNS.Provider.Name)
		} else if len(r.DNS.Records.NS) > 0 {
			b.WriteString("The nameservers were not recognized as a common DNS host. ")
		}
	}
	if w, ok := primaryWeb(r); ok {
		if w.Title != "" {
			fmt.Fprintf(&b, "The site responds as %q. ", w.Title)
		} else if w.Status > 0 {
			fmt.Fprintf(&b, "The site responded with HTTP %d. ", w.Status)
		}
	} else if r.Web == nil {
		// web was not part of this run
	} else {
		b.WriteString("The website did not respond. ")
	}
	switch {
	case r.Mail != nil && r.Mail.NullMX:
		b.WriteString("Mail is explicitly disabled with a null MX. ")
	case r.Mail != nil && realMX(r):
		if r.Mail.Provider.Name != "" && r.Mail.Provider.Name != "unknown" && r.Mail.Provider.Name != "none" {
			fmt.Fprintf(&b, "Mail is handled by %s. ", r.Mail.Provider.Name)
		} else {
			b.WriteString("Mail exchangers are published. ")
		}
	case r.Mail != nil:
		b.WriteString("No MX records were found. ")
	}
	if note := notable(findings); note != "" {
		b.WriteString(note)
	} else {
		b.WriteString("No high-severity configuration issues stood out.")
	}
	return strings.TrimSpace(b.String())
}

func purposePhrase(purpose string, r *model.Report) string {
	switch purpose {
	case "placeholder":
		return "a placeholder page"
	case "parked":
		return "a parked domain"
	case "redirect":
		if w, ok := primaryWeb(r); ok {
			if h := hostOfURL(w.FinalURL); h != "" {
				return "a redirect to " + h
			}
		}
		return "a redirect"
	case "ecommerce":
		return "an online store"
	case "marketing_site":
		return "a public website"
	case "web_application":
		return "a web application"
	case "mail_only":
		return "a mail-only domain"
	default:
		return "a domain without a clear public role"
	}
}

func notable(findings []model.Finding) string {
	var parts []string
	for _, f := range findings {
		if f.Severity == "high" || f.Severity == "medium" {
			parts = append(parts, f.Title)
		}
		if len(parts) == 3 {
			break
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "Notable: " + strings.Join(parts, "; ") + "."
}

func primaryWeb(r *model.Report) (model.Web, bool) {
	for _, w := range r.Web {
		if w.Host == r.Domain && w.Status > 0 {
			return w, true
		}
	}
	for _, w := range r.Web {
		if w.Status > 0 {
			return w, true
		}
	}
	return model.Web{}, false
}

func webText(r *model.Report) (string, string) {
	w, ok := primaryWeb(r)
	if !ok {
		return "", ""
	}
	return w.Title, w.Excerpt
}

func apexPages(r *model.Report) []model.Web {
	var out []model.Web
	for _, w := range r.Web {
		if w.Host == r.Domain || w.Host == "www."+r.Domain {
			out = append(out, w)
		}
	}
	if len(out) == 0 && len(r.Web) > 0 {
		return []model.Web{r.Web[0]}
	}
	return out
}

func spfHasNetwork(spf model.SPF) bool {
	for _, m := range spf.Mechanisms {
		switch m.Type {
		case "ip4", "ip6", "a", "mx", "exists":
			return true
		}
	}
	return false
}

func hasTech(r *model.Report, names ...string) bool {
	set := map[string]bool{}
	for _, n := range names {
		set[n] = true
	}
	for _, w := range apexPages(r) {
		for _, t := range w.Technologies {
			if set[t.Name] {
				return true
			}
		}
	}
	return false
}

func hasCategory(r *model.Report, cat string) bool {
	for _, w := range apexPages(r) {
		for _, t := range w.Technologies {
			if t.Category == cat {
				return true
			}
		}
	}
	return false
}

func sevRank(s string) int {
	switch s {
	case "high":
		return 0
	case "medium":
		return 1
	case "low":
		return 2
	default:
		return 3
	}
}

func hostOfURL(raw string) string {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, "https://")
	raw = strings.TrimPrefix(raw, "http://")
	if i := strings.IndexAny(raw, "/:"); i >= 0 {
		raw = raw[:i]
	}
	return normalize.Host(raw)
}

func parseTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	layouts := []string{
		time.RFC3339,
		"2006-01-02T15:04:05Z",
		"2006-01-02 15:04:05",
		"2006-01-02",
		"02-Jan-2006",
		"2006.01.02",
	}
	var last error
	for _, layout := range layouts {
		t, err := time.Parse(layout, s)
		if err == nil {
			return t, nil
		}
		last = err
	}
	return time.Time{}, last
}
