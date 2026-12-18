package stable

import (
	"sort"
	"strings"

	"github.com/trawn3333/dinf/internal/model"
)

// Finish sorts every list, rounds timings, and strips volatile error text.
func Finish(rep *model.Report) {
	if rep == nil {
		return
	}
	rep.ElapsedMS = RoundMS(rep.ElapsedMS)
	rep.Errors = cleanErrors(rep.Errors)
	sort.Slice(rep.Warnings, func(i, j int) bool {
		if rep.Warnings[i].Code == rep.Warnings[j].Code {
			return rep.Warnings[i].Check < rep.Warnings[j].Check
		}
		return rep.Warnings[i].Code < rep.Warnings[j].Code
	})
	sort.Slice(rep.Errors, func(i, j int) bool {
		if rep.Errors[i].Check == rep.Errors[j].Check {
			return rep.Errors[i].Message < rep.Errors[j].Message
		}
		return rep.Errors[i].Check < rep.Errors[j].Check
	})
	sort.Slice(rep.Skipped, func(i, j int) bool { return rep.Skipped[i].Check < rep.Skipped[j].Check })
	sort.Strings(rep.Options.Only)
	sort.Strings(rep.Options.Resolvers)
	finishDNS(rep.DNS)
	finishSubs(rep.Subdomains)
	for i := range rep.Hosts {
		finishHost(&rep.Hosts[i])
	}
	sort.Slice(rep.Hosts, func(i, j int) bool {
		if roleRank(rep.Hosts[i].Role) == roleRank(rep.Hosts[j].Role) {
			return rep.Hosts[i].Name < rep.Hosts[j].Name
		}
		return roleRank(rep.Hosts[i].Role) < roleRank(rep.Hosts[j].Role)
	})
	for i := range rep.Web {
		finishWeb(&rep.Web[i])
	}
	sort.Slice(rep.Web, func(i, j int) bool { return rep.Web[i].URL < rep.Web[j].URL })
	for i := range rep.TLS {
		rep.TLS[i].Error = SanitizeError(rep.TLS[i].Error)
		rep.TLS[i].VerifyError = SanitizeError(rep.TLS[i].VerifyError)
		sort.Strings(rep.TLS[i].SANs)
	}
	sort.Slice(rep.TLS, func(i, j int) bool { return rep.TLS[i].Host < rep.TLS[j].Host })
	sort.Slice(rep.OSHints, func(i, j int) bool {
		if rep.OSHints[i].Host == rep.OSHints[j].Host {
			if rep.OSHints[i].Source == rep.OSHints[j].Source {
				return rep.OSHints[i].Guess < rep.OSHints[j].Guess
			}
			return rep.OSHints[i].Source < rep.OSHints[j].Source
		}
		return rep.OSHints[i].Host < rep.OSHints[j].Host
	})
	finishMail(rep.Mail)
	sort.Slice(rep.ThirdParty, func(i, j int) bool {
		if rep.ThirdParty[i].Name == rep.ThirdParty[j].Name {
			return rep.ThirdParty[i].Record < rep.ThirdParty[j].Record
		}
		return rep.ThirdParty[i].Name < rep.ThirdParty[j].Name
	})
	if rep.RDAP != nil {
		rep.RDAP.Error = SanitizeError(rep.RDAP.Error)
		sort.Strings(rep.RDAP.Status)
		sort.Strings(rep.RDAP.Nameservers)
	}
	if rep.Summary != nil {
		sort.Strings(rep.Summary.Hosting)
		sort.Strings(rep.Summary.Stack)
		sort.Slice(rep.Summary.Findings, func(i, j int) bool {
			if sev(rep.Summary.Findings[i].Severity) == sev(rep.Summary.Findings[j].Severity) {
				return rep.Summary.Findings[i].Title < rep.Summary.Findings[j].Title
			}
			return sev(rep.Summary.Findings[i].Severity) < sev(rep.Summary.Findings[j].Severity)
		})
	}
}

func cleanErrors(in []model.CheckError) []model.CheckError {
	if in == nil {
		return []model.CheckError{}
	}
	out := make([]model.CheckError, len(in))
	for i, e := range in {
		e.Message = SanitizeError(e.Message)
		out[i] = e
	}
	return out
}

func finishDNS(d *model.DNS) {
	if d == nil {
		return
	}
	r := &d.Records
	sort.Strings(r.A)
	sort.Strings(r.AAAA)
	sort.Strings(r.CNAME)
	sort.Strings(r.TXT)
	for i := range r.NS {
		sort.Strings(r.NS[i].IPs)
	}
	sort.Slice(r.NS, func(i, j int) bool { return r.NS[i].Host < r.NS[j].Host })
	for i := range r.MX {
		sort.Strings(r.MX[i].IPs)
	}
	sort.Slice(r.MX, func(i, j int) bool {
		if r.MX[i].Preference == r.MX[j].Preference {
			return r.MX[i].Host < r.MX[j].Host
		}
		return r.MX[i].Preference < r.MX[j].Preference
	})
	sort.Slice(r.CAA, func(i, j int) bool {
		if r.CAA[i].Tag == r.CAA[j].Tag {
			return r.CAA[i].Value < r.CAA[j].Value
		}
		return r.CAA[i].Tag < r.CAA[j].Tag
	})
	sort.Slice(r.SRV, func(i, j int) bool {
		if r.SRV[i].Service == r.SRV[j].Service {
			if r.SRV[i].Priority == r.SRV[j].Priority {
				return r.SRV[i].Target < r.SRV[j].Target
			}
			return r.SRV[i].Priority < r.SRV[j].Priority
		}
		return r.SRV[i].Service < r.SRV[j].Service
	})
	sort.Slice(r.HTTPS, func(i, j int) bool {
		if r.HTTPS[i].Priority == r.HTTPS[j].Priority {
			return r.HTTPS[i].Target < r.HTTPS[j].Target
		}
		return r.HTTPS[i].Priority < r.HTTPS[j].Priority
	})
	sort.Slice(d.AXFR.Nameservers, func(i, j int) bool {
		return d.AXFR.Nameservers[i].Nameserver < d.AXFR.Nameservers[j].Nameserver
	})
	for i := range d.AXFR.Nameservers {
		d.AXFR.Nameservers[i].Error = SanitizeError(d.AXFR.Nameservers[i].Error)
	}
	sanitizeStatus(&r.Status.A)
	sanitizeStatus(&r.Status.AAAA)
	sanitizeStatus(&r.Status.CNAME)
	sanitizeStatus(&r.Status.NS)
	sanitizeStatus(&r.Status.SOA)
	sanitizeStatus(&r.Status.MX)
	sanitizeStatus(&r.Status.TXT)
	sanitizeStatus(&r.Status.CAA)
	sanitizeStatus(&r.Status.SRV)
	sanitizeStatus(&r.Status.HTTPS)
	d.DNSSEC.Error = SanitizeError(d.DNSSEC.Error)
}

func finishSubs(s *model.Subdomains) {
	if s == nil {
		return
	}
	sort.Strings(s.WildcardIPs)
	s.CertificateTransparency.Error = SanitizeError(s.CertificateTransparency.Error)
	for i := range s.Names {
		sort.Strings(s.Names[i].Sources)
		sort.Strings(s.Names[i].IPs)
		s.Names[i].Error = SanitizeError(s.Names[i].Error)
	}
	sort.Slice(s.Names, func(i, j int) bool { return s.Names[i].Name < s.Names[j].Name })
}

func finishHost(h *model.Host) {
	sort.Slice(h.IPs, func(i, j int) bool { return h.IPs[i].Address < h.IPs[j].Address })
	for i := range h.IPs {
		h.IPs[i].LookupError = SanitizeError(h.IPs[i].LookupError)
	}
	sort.Slice(h.Ports, func(i, j int) bool { return h.Ports[i].Port < h.Ports[j].Port })
	for i := range h.Ports {
		h.Ports[i].LatencyMS = RoundMS(h.Ports[i].LatencyMS)
	}
	if h.Ping != nil {
		h.Ping.RTTMS = RoundMS(h.Ping.RTTMS)
		h.Ping.Error = SanitizeError(h.Ping.Error)
	}
}

func finishWeb(w *model.Web) {
	w.Error = SanitizeError(w.Error)
	w.URL = NormalizeURL(w.URL)
	w.FinalURL = NormalizeURL(w.FinalURL)
	w.Via = NormalizeVia(w.Via)
	for i := range w.Redirects {
		w.Redirects[i].URL = NormalizeURL(w.Redirects[i].URL)
		w.Redirects[i].Location = NormalizeURL(w.Redirects[i].Location)
	}
	sort.Slice(w.Cookies, func(i, j int) bool { return w.Cookies[i].Name < w.Cookies[j].Name })
	sort.Slice(w.Technologies, func(i, j int) bool {
		if w.Technologies[i].Category == w.Technologies[j].Category {
			return w.Technologies[i].Name < w.Technologies[j].Name
		}
		return w.Technologies[i].Category < w.Technologies[j].Category
	})
	for k, v := range w.Headers {
		if volatileHeader(k) {
			delete(w.Headers, k)
			continue
		}
		if k == "via" {
			v = NormalizeVia(v)
		}
		w.Headers[k] = v
	}
	if w.Robots != nil {
		w.Robots.Error = SanitizeError(w.Robots.Error)
	}
	if w.Sitemap != nil {
		w.Sitemap.Error = SanitizeError(w.Sitemap.Error)
	}
	if w.SecurityTxt != nil {
		w.SecurityTxt.Error = SanitizeError(w.SecurityTxt.Error)
	}
}

func finishMail(m *model.Mail) {
	if m == nil {
		return
	}
	for i := range m.MX {
		sort.Strings(m.MX[i].IPs)
	}
	sort.Slice(m.MX, func(i, j int) bool {
		if m.MX[i].Preference == m.MX[j].Preference {
			return m.MX[i].Host < m.MX[j].Host
		}
		return m.MX[i].Preference < m.MX[j].Preference
	})
	sort.Strings(m.SPF.Records)
	sort.Strings(m.SPF.Includes)
	sort.Strings(m.SPF.Warnings)
	sort.Slice(m.SPF.IncludeRecords, func(i, j int) bool { return m.SPF.IncludeRecords[i].Domain < m.SPF.IncludeRecords[j].Domain })
	for i := range m.SPF.IncludeRecords {
		m.SPF.IncludeRecords[i].Error = SanitizeError(m.SPF.IncludeRecords[i].Error)
	}
	m.SPF.Error = SanitizeError(m.SPF.Error)
	sort.Strings(m.DMARC.RUA)
	sort.Strings(m.DMARC.RUF)
	sort.Strings(m.DMARC.Warnings)
	m.DMARC.Error = SanitizeError(m.DMARC.Error)
	sort.Strings(m.DKIM.Checked)
	sort.Slice(m.DKIM.Records, func(i, j int) bool { return m.DKIM.Records[i].Selector < m.DKIM.Records[j].Selector })
	for i := range m.DKIM.Records {
		m.DKIM.Records[i].Error = SanitizeError(m.DKIM.Records[i].Error)
	}
	sort.Strings(m.MTASTS.MX)
	m.MTASTS.Error = SanitizeError(m.MTASTS.Error)
	sort.Strings(m.TLSRPT.RUA)
	for i := range m.SMTP {
		sort.Strings(m.SMTP[i].EHLO)
		m.SMTP[i].Error = SanitizeError(m.SMTP[i].Error)
	}
	sort.Slice(m.SMTP, func(i, j int) bool { return m.SMTP[i].Host < m.SMTP[j].Host })
}

func volatileHeader(k string) bool {
	switch strings.ToLower(k) {
	case "cf-ray", "x-github-request-id", "x-vercel-id", "x-amz-cf-id", "x-amz-cf-pop",
		"fly-request-id", "x-nf-request-id", "x-timer", "x-request-id", "x-served-by", "x-cache", "link":
		return true
	default:
		return false
	}
}

func sanitizeStatus(s *model.CheckStatus) {
	if s == nil {
		return
	}
	s.Error = SanitizeError(s.Error)
}

func roleRank(role string) int {
	switch role {
	case "apex":
		return 0
	case "subdomain":
		return 1
	case "mail":
		return 2
	case "mx":
		return 3
	default:
		return 4
	}
}

func sev(s string) int {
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
