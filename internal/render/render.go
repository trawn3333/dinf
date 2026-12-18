// Package render writes a report as text or JSON.
package render

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/trawn3333/dinf/internal/model"
)

// JSON writes the stable document.
func JSON(w io.Writer, rep *model.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(rep)
}

// Text writes the terminal report. color enables ANSI.
func Text(w io.Writer, rep *model.Report, color bool) {
	p := &printer{w: w, color: color}
	p.line(p.bold(p.cyan(fmt.Sprintf("dinf %s", rep.Tool.Version))) + "  " + p.bold(rep.Domain))
	when := rep.QueriedAt
	if t, err := time.Parse(time.RFC3339, rep.QueriedAt); err == nil {
		when = t.UTC().Format("2006-01-02 15:04:05 UTC")
	}
	p.line(fmt.Sprintf("%s   %s   schema %s", when, fmtDuration(rep.ElapsedMS), rep.SchemaVersion))
	if rep.Options.Quick {
		p.line(p.dim("quick scan"))
	}
	if len(rep.Warnings) > 0 {
		p.blank()
		p.line(p.yellow(p.bold("Warnings")))
		for _, warn := range rep.Warnings {
			p.wrap("  ", warn.Message)
		}
	}
	if len(rep.Skipped) > 0 {
		names := make([]string, 0, len(rep.Skipped))
		for _, s := range rep.Skipped {
			names = append(names, s.Check)
		}
		p.line(p.dim("Skipped: " + strings.Join(names, ", ")))
	}
	if rep.Summary != nil {
		p.section("Summary")
		p.wrap("  ", rep.Summary.Narrative)
		if rep.Summary.Purpose != "" {
			p.kv("Role", rep.Summary.Purpose)
		}
		if len(rep.Summary.Hosting) > 0 {
			p.kv("Hosting", strings.Join(rep.Summary.Hosting, "; "))
		}
		if len(rep.Summary.Stack) > 0 {
			p.kv("Stack", strings.Join(rep.Summary.Stack, ", "))
		}
		if len(rep.Summary.Findings) > 0 {
			p.line("  Findings")
			for _, f := range rep.Summary.Findings {
				p.line(fmt.Sprintf("    %s  %s", p.sev(f.Severity), f.Title))
				if f.Detail != "" {
					p.wrap("      ", f.Detail)
				}
			}
		}
	}
	if rep.DNS != nil {
		p.section("DNS")
		p.kv("Resolver", rep.DNS.Resolver)
		p.kv("Provider", fmtInfer(rep.DNS.Provider))
		p.kv("DNSSEC", dnssecLine(rep.DNS.DNSSEC))
		p.kv("AXFR", rep.DNS.AXFR.Status)
		for _, ns := range rep.DNS.AXFR.Nameservers {
			extra := ns.Status
			if ns.RecordCount > 0 {
				extra += fmt.Sprintf(" (%d records)", ns.RecordCount)
			}
			if ns.Error != "" && ns.Status != "allowed" {
				extra += " — " + one(ns.Error, 80)
			}
			label := ns.Nameserver
			if ns.Address != "" {
				label += " " + ns.Address
			}
			p.kv("", label+"  "+extra)
		}
		p.rec("A", rep.DNS.Records.Status.A, rep.DNS.Records.A)
		p.rec("AAAA", rep.DNS.Records.Status.AAAA, rep.DNS.Records.AAAA)
		p.rec("CNAME", rep.DNS.Records.Status.CNAME, rep.DNS.Records.CNAME)
		var ns []string
		for _, n := range rep.DNS.Records.NS {
			line := n.Host
			if len(n.IPs) > 0 {
				line += "  " + strings.Join(n.IPs, ", ")
			}
			ns = append(ns, line)
		}
		if rep.DNS.Records.Status.NS.Status == model.StatusFailed {
			p.kv("NS", "FAILED "+one(rep.DNS.Records.Status.NS.Error, 80))
		} else if len(ns) == 0 {
			p.kv("NS", "none")
		} else {
			p.list("NS", ns)
		}
		if rep.DNS.Records.Status.SOA.Status == model.StatusFailed {
			p.kv("SOA", "FAILED "+one(rep.DNS.Records.Status.SOA.Error, 80))
		} else if rep.DNS.Records.SOA != nil {
			soa := rep.DNS.Records.SOA
			p.kv("SOA", fmt.Sprintf("%s  %s  serial %d", soa.NS, soa.Email, soa.Serial))
		} else {
			p.kv("SOA", "none")
		}
		var mx []string
		for _, m := range rep.DNS.Records.MX {
			if m.Null {
				mx = append(mx, "null MX")
				continue
			}
			mx = append(mx, fmt.Sprintf("%d %s", m.Preference, m.Host))
		}
		if rep.DNS.Records.Status.MX.Status == model.StatusFailed {
			p.kv("MX", "FAILED "+one(rep.DNS.Records.Status.MX.Error, 80))
		} else if len(mx) == 0 {
			p.kv("MX", "none")
		} else {
			p.list("MX", mx)
		}
		p.rec("TXT", rep.DNS.Records.Status.TXT, clipAll(rep.DNS.Records.TXT, 100))
		var caa []string
		for _, c := range rep.DNS.Records.CAA {
			caa = append(caa, fmt.Sprintf("%d %s %s", c.Flag, c.Tag, c.Value))
		}
		p.rec("CAA", rep.DNS.Records.Status.CAA, caa)
		var srv []string
		for _, s := range rep.DNS.Records.SRV {
			srv = append(srv, fmt.Sprintf("%s %d %s:%d", s.Service, s.Priority, s.Target, s.Port))
		}
		p.rec("SRV", rep.DNS.Records.Status.SRV, srv)
	}
	if rep.Subdomains != nil {
		p.section("Subdomains")
		wild := "no"
		if rep.Subdomains.Wildcard {
			wild = "yes"
			if len(rep.Subdomains.WildcardIPs) > 0 {
				wild += " (" + strings.Join(rep.Subdomains.WildcardIPs, ", ") + ")"
			}
		}
		p.kv("Wildcard", wild)
		if rep.Subdomains.Checked > 0 {
			failed := 0
			resolved := 0
			for _, n := range rep.Subdomains.Names {
				if n.Status == model.StatusFailed {
					failed++
				} else if n.Resolved {
					resolved++
				}
			}
			line := fmt.Sprintf("%d names, %d resolved", rep.Subdomains.Checked, resolved)
			if failed > 0 {
				line += fmt.Sprintf(", %d failed", failed)
			}
			p.kv("Checked", line)
		}
		if rep.Subdomains.WildcardSuppressed > 0 {
			p.kv("Suppressed", fmt.Sprintf("%d wildcard wordlist hits", rep.Subdomains.WildcardSuppressed))
		}
		ct := rep.Subdomains.CertificateTransparency
		if ct.Source != "" || ct.Error != "" {
			line := ct.Source
			if ct.NamesSeen > 0 {
				line += fmt.Sprintf(" (%d names seen)", ct.NamesSeen)
			}
			if ct.Error != "" {
				if line != "" {
					line += " — "
				}
				line += one(ct.Error, 90)
			}
			p.kv("Certificates", line)
		}
		shown := rep.Subdomains.Names
		limit := 40
		if len(shown) > limit {
			shown = shown[:limit]
		}
		for _, n := range shown {
			state := "no address"
			if n.Status == model.StatusFailed {
				state = "FAILED " + one(n.Error, 60)
			} else if n.Resolved {
				state = strings.Join(n.IPs, ", ")
			}
			if n.WildcardMatch {
				state += " wildcard"
			}
			p.line(fmt.Sprintf("  %s  %s  [%s]", n.Name, state, strings.Join(n.Sources, ",")))
		}
		if extra := len(rep.Subdomains.Names) - len(shown); extra > 0 {
			p.kv("", fmt.Sprintf("… %d more", extra))
		}
	}
	if rep.Hosts != nil {
		p.section("Hosts")
		for _, h := range rep.Hosts {
			p.line("  " + p.bold(h.Name) + p.dim("  "+h.Role))
			for _, ip := range h.IPs {
				bits := []string{ip.Address}
				if ip.PTR != "" {
					bits = append(bits, "ptr "+ip.PTR)
				}
				if ip.ASN > 0 {
					bits = append(bits, fmt.Sprintf("AS%d", ip.ASN))
				}
				if ip.ASName != "" {
					bits = append(bits, one(ip.ASName, 40))
				}
				if ip.Country != "" {
					bits = append(bits, ip.Country)
				}
				if ip.Network != "" {
					bits = append(bits, ip.Network)
				}
				if ip.Private {
					bits = append(bits, "non-public")
				}
				p.line("    " + strings.Join(bits, "  "))
			}
			if len(h.Ports) > 0 {
				var ports []string
				for _, port := range h.Ports {
					item := fmt.Sprintf("%d %s", port.Port, port.State)
					if port.Open && port.LatencyMS > 0 {
						item += fmt.Sprintf(" %dms", port.LatencyMS)
					}
					if port.Open {
						item = p.green(item)
					} else if port.State == "filtered" {
						item = p.dim(item)
					}
					ports = append(ports, item)
				}
				p.line("    ports  " + strings.Join(ports, "  "))
			}
			if h.Ping != nil {
				if h.Ping.Reachable {
					extra := fmt.Sprintf("%dms", h.Ping.RTTMS)
					if h.Ping.TTL > 0 {
						extra += fmt.Sprintf(" ttl %d", h.Ping.TTL)
					}
					p.line("    ping   " + extra + " (" + h.Ping.Method + ")")
				} else {
					msg := "no reply"
					if h.Ping.Error != "" {
						msg = one(h.Ping.Error, 60)
					}
					p.line("    ping   " + msg)
				}
			}
		}
	}
	if rep.Web != nil {
		p.section("Web")
		for _, w := range rep.Web {
			p.line("  " + p.bold(w.URL))
			if w.Error != "" && w.Status == 0 {
				p.kv("Error", one(w.Error, 100))
				continue
			}
			p.kv("Status", fmt.Sprintf("%d", w.Status))
			if w.FinalURL != "" && w.FinalURL != w.URL {
				p.kv("Final", w.FinalURL)
			}
			for _, hop := range w.Redirects {
				p.kv("Redirect", fmt.Sprintf("%d %s", hop.Status, hop.Location))
			}
			p.kv("Title", w.Title)
			if w.Server != "" {
				p.kv("Server", w.Server)
			}
			if w.PoweredBy != "" {
				p.kv("Powered-By", w.PoweredBy)
			}
			if w.Via != "" {
				p.kv("Via", one(w.Via, 80))
			}
			if len(w.Technologies) > 0 {
				var tech []string
				for _, t := range w.Technologies {
					tech = append(tech, t.Name)
				}
				p.kv("Stack", strings.Join(tech, ", "))
			}
			var missing []string
			for _, name := range model.SecurityHeaderNames() {
				h := w.SecurityHeaders[name]
				if !h.Present && (name == "strict-transport-security" || name == "content-security-policy" || name == "x-content-type-options" || name == "x-frame-options") {
					missing = append(missing, name)
				}
			}
			if len(missing) > 0 {
				p.kv("Missing", strings.Join(missing, ", "))
			}
			if len(w.Cookies) > 0 {
				var cs []string
				for _, c := range w.Cookies {
					flags := c.Name
					if c.Secure {
						flags += "; Secure"
					}
					if c.HTTPOnly {
						flags += "; HttpOnly"
					}
					if c.SameSite != "" {
						flags += "; SameSite=" + c.SameSite
					}
					cs = append(cs, flags)
				}
				p.kv("Cookies", strings.Join(cs, " | "))
			}
			if w.Retrieval == model.StatusFailed && w.Status == 0 {
				p.kv("Result", one(w.Error, 100))
			}
			if w.Robots != nil {
				p.kv("robots.txt", docLine(w.Robots))
			}
			if w.Sitemap != nil {
				p.kv("sitemap", docLine(w.Sitemap))
			}
			if w.SecurityTxt != nil {
				p.kv("security.txt", docLine(w.SecurityTxt))
			}
		}
	}
	if rep.TLS != nil {
		p.section("TLS")
		for _, c := range rep.TLS {
			p.line("  " + p.bold(c.Host))
			if c.Error != "" && c.Protocol == "" {
				p.kv("Error", one(c.Error, 100))
				continue
			}
			p.kv("Protocol", strings.TrimSpace(c.Protocol+"  "+c.Cipher))
			p.kv("Subject", one(c.Subject, 90))
			p.kv("Issuer", one(c.Issuer, 90))
			if c.NotBefore != "" || c.NotAfter != "" {
				p.kv("Validity", c.NotBefore+"  →  "+c.NotAfter)
			}
			if len(c.SANs) > 0 {
				sans := c.SANs
				extra := ""
				if len(sans) > 8 {
					extra = fmt.Sprintf(" (+%d)", len(sans)-8)
					sans = sans[:8]
				}
				p.kv("SANs", strings.Join(sans, ", ")+extra)
			}
			if c.VerifyError != "" {
				p.kv("Verify", one(c.VerifyError, 90))
			}
		}
	}
	if rep.OSHints != nil && len(rep.OSHints) > 0 {
		p.section("OS hints (guesses)")
		for _, h := range rep.OSHints {
			p.kv(h.Host, fmt.Sprintf("%s  [%s, %s]", h.Guess, h.Confidence, h.Source))
			p.wrap("                  ", h.Evidence)
		}
	}
	if rep.Mail != nil {
		p.section("Mail")
		if rep.Mail.NullMX {
			p.kv("MX", "null (does not accept mail)")
		} else {
			var mx []string
			for _, m := range rep.Mail.MX {
				mx = append(mx, fmt.Sprintf("%d %s", m.Preference, m.Host))
			}
			p.list("MX", mx)
		}
		p.kv("Provider", fmtInfer(rep.Mail.Provider))
		if rep.Mail.SPF.Retrieval == model.StatusFailed {
			p.kv("SPF", "FAILED "+one(rep.Mail.SPF.Error, 80))
		} else if rep.Mail.SPF.Present {
			line := "valid"
			if !rep.Mail.SPF.Valid {
				line = "invalid"
			}
			if rep.Mail.SPF.HasAll {
				line += " " + spfAll(rep.Mail.SPF.All)
			}
			if len(rep.Mail.SPF.Includes) > 0 {
				line += " includes " + strings.Join(rep.Mail.SPF.Includes, ", ")
			}
			p.kv("SPF", line)
			for _, w := range rep.Mail.SPF.Warnings {
				p.kv("", w)
			}
		} else {
			p.kv("SPF", "absent")
		}
		if rep.Mail.DMARC.Retrieval == model.StatusFailed {
			p.kv("DMARC", "FAILED "+one(rep.Mail.DMARC.Error, 80))
		} else if rep.Mail.DMARC.Present {
			line := rep.Mail.DMARC.Policy
			if !rep.Mail.DMARC.Valid {
				line = "invalid"
			}
			if rep.Mail.DMARC.Pct != nil {
				line += fmt.Sprintf(" pct=%d", *rep.Mail.DMARC.Pct)
			}
			if len(rep.Mail.DMARC.RUA) > 0 {
				line += " " + strings.Join(rep.Mail.DMARC.RUA, ",")
			}
			p.kv("DMARC", line)
		} else {
			p.kv("DMARC", "absent")
		}
		if len(rep.Mail.DKIM.Records) == 0 && rep.Mail.DKIM.Empty > 0 {
			p.kv("DKIM", fmt.Sprintf("empty p= (revoked) on %d selectors", rep.Mail.DKIM.Empty))
		} else if len(rep.Mail.DKIM.Records) == 0 {
			p.kv("DKIM", fmt.Sprintf("no key in %d common selectors", len(rep.Mail.DKIM.Checked)))
		} else {
			var sels []string
			for _, rec := range rep.Mail.DKIM.Records {
				sels = append(sels, rec.Selector)
			}
			p.kv("DKIM", strings.Join(sels, ", "))
		}
		if rep.Mail.MTASTS.Present {
			p.kv("MTA-STS", strings.TrimSpace(rep.Mail.MTASTS.Mode+" id="+rep.Mail.MTASTS.ID))
		} else {
			p.kv("MTA-STS", "absent")
		}
		if rep.Mail.TLSRPT.Present {
			p.kv("TLS-RPT", strings.Join(rep.Mail.TLSRPT.RUA, ", "))
		} else {
			p.kv("TLS-RPT", "absent")
		}
		if rep.Mail.BIMI.Present {
			p.kv("BIMI", rep.Mail.BIMI.Location)
		} else {
			p.kv("BIMI", "absent")
		}
		for _, s := range rep.Mail.SMTP {
			line := s.Banner
			if s.Software != "" {
				line = s.Software + " — " + line
			}
			if s.STARTTLS {
				line += " STARTTLS"
				if s.TLSProtocol != "" {
					line += " " + s.TLSProtocol
				}
			}
			if s.Error != "" && s.Banner == "" {
				line = one(s.Error, 80)
			}
			p.kv("SMTP "+s.Host, line)
		}
	}
	if rep.ThirdParty != nil && len(rep.ThirdParty) > 0 {
		p.section("Third-party records")
		for _, s := range rep.ThirdParty {
			p.kv(s.Name, one(s.Record, 80))
		}
	}
	if rep.RDAP != nil {
		p.section("Registration")
		p.kv("Source", rep.RDAP.Source)
		p.kv("Registrar", rep.RDAP.Registrar)
		p.kv("Created", rep.RDAP.Created)
		p.kv("Updated", rep.RDAP.Updated)
		p.kv("Expires", rep.RDAP.Expires)
		p.list("Status", rep.RDAP.Status)
		p.list("NS", rep.RDAP.Nameservers)
		if rep.RDAP.Error != "" && rep.RDAP.Registrar == "" {
			p.kv("Error", one(rep.RDAP.Error, 100))
		}
	}
	if len(rep.Errors) > 0 {
		p.section("Check errors")
		for _, e := range rep.Errors {
			p.kv(e.Check, one(e.Message, 90))
		}
	}
	p.blank()
}

func spfAll(q string) string {
	switch q {
	case "pass":
		return "+all"
	case "fail":
		return "-all"
	case "softfail":
		return "~all"
	case "neutral":
		return "?all"
	default:
		return q
	}
}

func fmtInfer(in model.Inference) string {
	if in.Name == "" {
		return ""
	}
	if in.Confidence == "" {
		return in.Name
	}
	return in.Name + " (" + in.Confidence + ")"
}

func dnssecLine(d model.DNSSEC) string {
	if !d.Signed {
		return "not signed"
	}
	var bits []string
	if d.DS {
		bits = append(bits, "DS")
	}
	if d.DNSKEY {
		bits = append(bits, "DNSKEY")
	}
	if d.RRSIG {
		bits = append(bits, "RRSIG")
	}
	if d.Validated {
		bits = append(bits, "validated")
	}
	return "signed (" + strings.Join(bits, ", ") + ")"
}

func docLine(d *model.Doc) string {
	if d == nil {
		return ""
	}
	if d.Retrieval == model.StatusFailed {
		return "FAILED " + one(d.Error, 60)
	}
	state := fmt.Sprintf("HTTP %d", d.Status)
	if d.Present {
		state = fmt.Sprintf("present, %d bytes", d.Bytes)
		if d.Locations > 0 {
			state += fmt.Sprintf(", %d locations", d.Locations)
		}
	}
	return state
}

func clipAll(in []string, n int) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, one(s, n))
	}
	return out
}

func one(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func fmtDuration(ms int64) string {
	if ms < 1000 {
		return fmt.Sprintf("%dms", ms)
	}
	return fmt.Sprintf("%.1fs", float64(ms)/1000)
}

type printer struct {
	w     io.Writer
	color bool
}

func (p *printer) line(s string) { fmt.Fprintln(p.w, s) }
func (p *printer) blank()        { fmt.Fprintln(p.w) }

func (p *printer) section(title string) {
	p.blank()
	p.line(p.bold(p.cyan(title)))
}

func (p *printer) kv(key, val string) {
	if strings.TrimSpace(val) == "" && key == "" {
		return
	}
	if key == "" {
		p.line(fmt.Sprintf("  %s%s", strings.Repeat(" ", 16), val))
		return
	}
	if len(key) > 16 {
		key = key[:15] + "…"
	}
	p.line(fmt.Sprintf("  %s%s", pad(key, 16), val))
}

func (p *printer) rec(key string, st model.CheckStatus, vals []string) {
	if st.Status == model.StatusFailed {
		p.kv(key, "FAILED "+one(st.Error, 80))
		if len(vals) > 0 {
			p.list("", vals)
		}
		return
	}
	if len(vals) == 0 {
		if st.Status == model.StatusEmpty || st.Status == model.StatusOK {
			p.kv(key, "none")
		}
		return
	}
	p.list(key, vals)
}

func (p *printer) list(key string, vals []string) {
	if len(vals) == 0 {
		return
	}
	p.kv(key, vals[0])
	for _, v := range vals[1:] {
		p.kv("", v)
	}
}

func (p *printer) wrap(prefix, text string) {
	text = strings.Join(strings.Fields(text), " ")
	width := 88 - len(prefix)
	if width < 24 {
		width = 24
	}
	for len(text) > 0 {
		if len(text) <= width {
			p.line(prefix + text)
			return
		}
		cut := strings.LastIndex(text[:width], " ")
		if cut < 24 {
			cut = width
		}
		p.line(prefix + text[:cut])
		text = strings.TrimSpace(text[cut:])
	}
}

func (p *printer) sev(s string) string {
	label := fmt.Sprintf("%-6s", s)
	switch s {
	case "high":
		return p.red(label)
	case "medium":
		return p.yellow(label)
	case "low":
		return p.cyan(label)
	default:
		return p.dim(label)
	}
}

func pad(s string, n int) string {
	if len(s) >= n {
		return s
	}
	return s + strings.Repeat(" ", n-len(s))
}

func (p *printer) paint(code, s string) string {
	if !p.color || s == "" {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}
func (p *printer) bold(s string) string  { return p.paint("1", s) }
func (p *printer) dim(s string) string   { return p.paint("2", s) }
func (p *printer) red(s string) string   { return p.paint("31", s) }
func (p *printer) green(s string) string { return p.paint("32", s) }
func (p *printer) yellow(s string) string {
	return p.paint("33", s)
}
func (p *printer) cyan(s string) string { return p.paint("36", s) }
