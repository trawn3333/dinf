package dnsx

import (
	"context"
	"strings"

	"github.com/miekg/dns"
	"github.com/trawn3333/dinf/internal/fanout"
	"github.com/trawn3333/dinf/internal/model"
	"github.com/trawn3333/dinf/internal/normalize"
	"github.com/trawn3333/dinf/internal/stable"
)

// Common SRV prefixes queried under the domain.
var SRVNames = []string{
	"_sip._tcp",
	"_sip._udp",
	"_sips._tcp",
	"_sipfederationtls._tcp",
	"_xmpp-client._tcp",
	"_xmpp-server._tcp",
	"_submission._tcp",
	"_submissions._tcp",
	"_imaps._tcp",
	"_pop3s._tcp",
	"_autodiscover._tcp",
	"_caldavs._tcp",
	"_carddavs._tcp",
	"_ldap._tcp",
	"_kerberos._tcp",
	"_kpasswd._tcp",
	"_matrix._tcp",
}

// Inspect queries the common record types, DNSSEC signals, and the DNS provider.
func Inspect(ctx context.Context, r *Resolver, domain string) (*model.DNS, []model.CheckError) {
	out := &model.DNS{Records: model.EmptyRecords()}
	type job struct {
		key   string
		name  string
		qtype uint16
	}
	jobs := []job{
		{"a", domain, dns.TypeA},
		{"aaaa", domain, dns.TypeAAAA},
		{"ns", domain, dns.TypeNS},
		{"soa", domain, dns.TypeSOA},
		{"mx", domain, dns.TypeMX},
		{"txt", domain, dns.TypeTXT},
		{"caa", domain, dns.TypeCAA},
		{"dnskey", domain, dns.TypeDNSKEY},
		{"ds", domain, dns.TypeDS},
		{"https", domain, dns.TypeHTTPS},
	}
	for _, s := range SRVNames {
		jobs = append(jobs, job{key: "srv", name: s + "." + domain, qtype: dns.TypeSRV})
	}
	msgs := make([]*dns.Msg, len(jobs))
	servers := make([]string, len(jobs))
	errs := make([]error, len(jobs))
	fanout.Do(ctx, 12, len(jobs), func(ctx context.Context, i int) {
		msg, srv, err := r.Exchange(ctx, jobs[i].name, jobs[i].qtype)
		msgs[i] = msg
		servers[i] = srv
		errs[i] = err
	})

	var checkErrs []model.CheckError
	srvSeen := 0
	var srvErr string
	for i, job := range jobs {
		if errs[i] != nil {
			msg := stable.SanitizeError(errs[i].Error())
			checkErrs = append(checkErrs, model.CheckError{Check: "dns:" + job.key, Message: msg})
			if job.key == "srv" {
				srvErr = msg
				continue
			}
			failRecord(out, job.key, msg)
			continue
		}
		msg := msgs[i]
		if msg == nil {
			failRecord(out, job.key, "no response")
			continue
		}
		if out.Resolver == "" && servers[i] != "" && (job.key == "a" || job.key == "ns") {
			out.Resolver = servers[i]
		}
		if msg.AuthenticatedData {
			out.DNSSEC.Validated = true
		}
		if hasRRSIG(msg) {
			out.DNSSEC.RRSIG = true
		}
		switch job.key {
		case "a":
			out.Records.A, out.Records.CNAME = mergeCNAME(out.Records.CNAME, addrsOfTypeA(msg))
			noteRecord(out, "a", len(out.Records.A))
		case "aaaa":
			out.Records.AAAA, out.Records.CNAME = mergeCNAME(out.Records.CNAME, addrsOfTypeAAAA(msg))
			noteRecord(out, "aaaa", len(out.Records.AAAA))
		case "ns":
			out.Records.NS = nsFrom(msg)
			noteRecord(out, "ns", len(out.Records.NS))
		case "soa":
			if soa := soaFrom(msg); soa != nil {
				out.Records.SOA = soa
				noteRecord(out, "soa", 1)
			} else {
				noteRecord(out, "soa", 0)
			}
		case "mx":
			out.Records.MX = mxFrom(msg)
			noteRecord(out, "mx", len(out.Records.MX))
		case "txt":
			out.Records.TXT = txtFrom(msg)
			noteRecord(out, "txt", len(out.Records.TXT))
		case "caa":
			out.Records.CAA = caaFrom(msg)
			noteRecord(out, "caa", len(out.Records.CAA))
		case "https":
			out.Records.HTTPS = httpsFrom(msg)
			noteRecord(out, "https", len(out.Records.HTTPS))
		case "dnskey":
			if msg.Rcode == dns.RcodeSuccess && hasType(msg, dns.TypeDNSKEY) {
				out.DNSSEC.DNSKEY = true
				out.DNSSEC.DNSKEYStatus = model.StatusOK
			} else {
				out.DNSSEC.DNSKEYStatus = model.StatusEmpty
			}
		case "ds":
			if msg.Rcode == dns.RcodeSuccess && hasType(msg, dns.TypeDS) {
				out.DNSSEC.DS = true
				out.DNSSEC.DSStatus = model.StatusOK
			} else {
				out.DNSSEC.DSStatus = model.StatusEmpty
			}
		case "srv":
			got := srvFrom(job.name, domain, msg)
			srvSeen += len(got)
			out.Records.SRV = append(out.Records.SRV, got...)
		}
	}
	if srvErr != "" {
		out.Records.Status.SRV = model.CheckStatus{Status: model.StatusFailed, Error: srvErr}
	} else {
		noteRecord(out, "srv", srvSeen)
	}
	cnameStatus(out)
	if out.Resolver == "" {
		for _, s := range servers {
			if s != "" {
				out.Resolver = s
				break
			}
		}
	}
	out.Records.NS = fillNS(ctx, r, out.Records.NS)
	out.Records.MX = fillMX(ctx, r, out.Records.MX)
	hosts := make([]string, 0, len(out.Records.NS))
	for _, ns := range out.Records.NS {
		hosts = append(hosts, ns.Host)
	}
	out.Provider = DNSProvider(hosts)
	out.DNSSEC.Signed = out.DNSSEC.DS || out.DNSSEC.DNSKEY || out.DNSSEC.RRSIG || out.DNSSEC.Validated
	return out, checkErrs
}

func hasRRSIG(msg *dns.Msg) bool {
	if msg == nil {
		return false
	}
	for _, rr := range append(append([]dns.RR{}, msg.Answer...), msg.Ns...) {
		if _, ok := rr.(*dns.RRSIG); ok {
			return true
		}
	}
	return false
}

func hasType(msg *dns.Msg, t uint16) bool {
	for _, rr := range msg.Answer {
		if rr.Header().Rrtype == t {
			return true
		}
	}
	return false
}

type addrResult struct {
	ips   []string
	cname []string
}

func addrsOfTypeA(msg *dns.Msg) addrResult {
	return collectAddrs(msg, true)
}

func addrsOfTypeAAAA(msg *dns.Msg) addrResult {
	return collectAddrs(msg, false)
}

func collectAddrs(msg *dns.Msg, v4 bool) addrResult {
	var out addrResult
	if msg == nil || msg.Rcode == dns.RcodeNameError {
		return out
	}
	for _, rr := range msg.Answer {
		switch v := rr.(type) {
		case *dns.A:
			if v4 && v.A != nil {
				out.ips = append(out.ips, v.A.String())
			}
		case *dns.AAAA:
			if !v4 && v.AAAA != nil {
				out.ips = append(out.ips, v.AAAA.String())
			}
		case *dns.CNAME:
			out.cname = append(out.cname, normalize.Host(v.Target))
		}
	}
	return out
}

func mergeCNAME(existing []string, ar addrResult) ([]string, []string) {
	seen := map[string]struct{}{}
	for _, c := range existing {
		seen[c] = struct{}{}
	}
	for _, c := range ar.cname {
		if _, ok := seen[c]; ok {
			continue
		}
		seen[c] = struct{}{}
		existing = append(existing, c)
	}
	if existing == nil {
		existing = []string{}
	}
	if ar.ips == nil {
		ar.ips = []string{}
	}
	return ar.ips, existing
}

func nsFrom(msg *dns.Msg) []model.NS {
	if msg == nil {
		return []model.NS{}
	}
	glue := map[string][]string{}
	for _, rr := range append(append([]dns.RR{}, msg.Answer...), msg.Extra...) {
		switch v := rr.(type) {
		case *dns.A:
			h := normalize.Host(v.Hdr.Name)
			glue[h] = append(glue[h], v.A.String())
		case *dns.AAAA:
			h := normalize.Host(v.Hdr.Name)
			glue[h] = append(glue[h], v.AAAA.String())
		}
	}
	var out []model.NS
	seen := map[string]struct{}{}
	for _, rr := range msg.Answer {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		h := normalize.Host(ns.Ns)
		if h == "" {
			continue
		}
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		ips := glue[h]
		if ips == nil {
			ips = []string{}
		}
		out = append(out, model.NS{Host: h, IPs: ips})
	}
	if out == nil {
		return []model.NS{}
	}
	return out
}

func fillNS(ctx context.Context, r *Resolver, ns []model.NS) []model.NS {
	for i := range ns {
		if len(ns[i].IPs) > 0 || r == nil {
			continue
		}
		ips, _, err := r.Resolve(ctx, ns[i].Host)
		if err == nil && ips != nil {
			ns[i].IPs = ips
		}
	}
	return ns
}

func soaFrom(msg *dns.Msg) *model.SOA {
	if msg == nil {
		return nil
	}
	for _, rr := range msg.Answer {
		soa, ok := rr.(*dns.SOA)
		if !ok {
			continue
		}
		return &model.SOA{
			NS:      normalize.Host(soa.Ns),
			Email:   soaEmail(soa.Mbox),
			Serial:  soa.Serial,
			Refresh: soa.Refresh,
			Retry:   soa.Retry,
			Expire:  soa.Expire,
			Minimum: soa.Minttl,
		}
	}
	return nil
}

func soaEmail(mbox string) string {
	mbox = strings.TrimSuffix(mbox, ".")
	i := strings.IndexByte(mbox, '.')
	if i <= 0 {
		return mbox
	}
	return mbox[:i] + "@" + mbox[i+1:]
}

func mxFrom(msg *dns.Msg) []model.MX {
	if msg == nil || msg.Rcode == dns.RcodeNameError {
		return []model.MX{}
	}
	var out []model.MX
	for _, rr := range msg.Answer {
		mx, ok := rr.(*dns.MX)
		if !ok {
			continue
		}
		host := normalize.Host(mx.Mx)
		null := host == "" || host == "."
		if null {
			host = "."
		}
		out = append(out, model.MX{
			Preference: int(mx.Preference),
			Host:       host,
			IPs:        []string{},
			Null:       null,
		})
	}
	if out == nil {
		return []model.MX{}
	}
	return out
}

func fillMX(ctx context.Context, r *Resolver, mx []model.MX) []model.MX {
	for i := range mx {
		if mx[i].Null || r == nil {
			continue
		}
		ips, _, err := r.Resolve(ctx, mx[i].Host)
		if err == nil && len(ips) > 0 {
			mx[i].IPs = ips
		} else if mx[i].IPs == nil {
			mx[i].IPs = []string{}
		}
	}
	return mx
}

func txtFrom(msg *dns.Msg) []string {
	if msg == nil || msg.Rcode == dns.RcodeNameError {
		return []string{}
	}
	var out []string
	for _, rr := range msg.Answer {
		txt, ok := rr.(*dns.TXT)
		if !ok {
			continue
		}
		out = append(out, strings.Join(txt.Txt, ""))
	}
	if out == nil {
		return []string{}
	}
	return out
}

func caaFrom(msg *dns.Msg) []model.CAA {
	if msg == nil || msg.Rcode == dns.RcodeNameError {
		return []model.CAA{}
	}
	var out []model.CAA
	for _, rr := range msg.Answer {
		caa, ok := rr.(*dns.CAA)
		if !ok {
			continue
		}
		out = append(out, model.CAA{Flag: caa.Flag, Tag: caa.Tag, Value: caa.Value})
	}
	if out == nil {
		return []model.CAA{}
	}
	return out
}

func httpsFrom(msg *dns.Msg) []model.HTTPSRR {
	if msg == nil || msg.Rcode == dns.RcodeNameError {
		return []model.HTTPSRR{}
	}
	var out []model.HTTPSRR
	for _, rr := range msg.Answer {
		h, ok := rr.(*dns.HTTPS)
		if !ok {
			continue
		}
		out = append(out, model.HTTPSRR{
			Priority: int(h.Priority),
			Target:   normalize.Host(h.Target),
			Params:   strings.TrimSpace(strings.TrimPrefix(h.String(), h.Hdr.String())),
		})
	}
	if out == nil {
		return []model.HTTPSRR{}
	}
	return out
}

func srvFrom(qname, domain string, msg *dns.Msg) []model.SRV {
	if msg == nil || msg.Rcode != dns.RcodeSuccess {
		return nil
	}
	service := strings.TrimSuffix(normalize.Host(qname), "."+normalize.Host(domain))
	var out []model.SRV
	for _, rr := range msg.Answer {
		srv, ok := rr.(*dns.SRV)
		if !ok {
			continue
		}
		out = append(out, model.SRV{
			Service:  service,
			Priority: int(srv.Priority),
			Weight:   int(srv.Weight),
			Port:     int(srv.Port),
			Target:   normalize.Host(srv.Target),
		})
	}
	return out
}

func failRecord(d *model.DNS, key, err string) {
	st := model.CheckStatus{Status: model.StatusFailed, Error: err}
	switch key {
	case "a":
		d.Records.Status.A = st
		d.Records.A = nil
	case "aaaa":
		d.Records.Status.AAAA = st
		d.Records.AAAA = nil
	case "ns":
		d.Records.Status.NS = st
		d.Records.NS = nil
	case "soa":
		d.Records.Status.SOA = st
		d.Records.SOA = nil
	case "mx":
		d.Records.Status.MX = st
		d.Records.MX = nil
	case "txt":
		d.Records.Status.TXT = st
		d.Records.TXT = nil
	case "caa":
		d.Records.Status.CAA = st
		d.Records.CAA = nil
	case "https":
		d.Records.Status.HTTPS = st
		d.Records.HTTPS = nil
	case "dnskey":
		d.DNSSEC.DNSKEYStatus = model.StatusFailed
		d.DNSSEC.Error = err
	case "ds":
		d.DNSSEC.DSStatus = model.StatusFailed
		if d.DNSSEC.Error == "" {
			d.DNSSEC.Error = err
		}
	}
}

func noteRecord(d *model.DNS, key string, n int) {
	st := model.CheckStatus{Status: model.StatusEmpty}
	if n > 0 {
		st.Status = model.StatusOK
	}
	switch key {
	case "a":
		d.Records.Status.A = st
	case "aaaa":
		d.Records.Status.AAAA = st
	case "ns":
		d.Records.Status.NS = st
	case "soa":
		d.Records.Status.SOA = st
	case "mx":
		d.Records.Status.MX = st
	case "txt":
		d.Records.Status.TXT = st
	case "caa":
		d.Records.Status.CAA = st
	case "https":
		d.Records.Status.HTTPS = st
	case "srv":
		d.Records.Status.SRV = st
		if st.Status == model.StatusEmpty && d.Records.SRV == nil {
			d.Records.SRV = []model.SRV{}
		}
	}
}

func cnameStatus(d *model.DNS) {
	if d.Records.Status.A.Status == model.StatusFailed && d.Records.Status.AAAA.Status == model.StatusFailed && len(d.Records.CNAME) == 0 {
		d.Records.Status.CNAME = model.CheckStatus{Status: model.StatusFailed, Error: "address lookups failed"}
		d.Records.CNAME = nil
		return
	}
	if len(d.Records.CNAME) == 0 {
		d.Records.Status.CNAME = model.CheckStatus{Status: model.StatusEmpty}
		if d.Records.CNAME == nil {
			d.Records.CNAME = []string{}
		}
		return
	}
	d.Records.Status.CNAME = model.CheckStatus{Status: model.StatusOK}
}
