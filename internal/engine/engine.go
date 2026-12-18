// Package engine runs the assessment.
package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/trawn3333/dinf/internal/config"
	"github.com/trawn3333/dinf/internal/ct"
	"github.com/trawn3333/dinf/internal/dnsx"
	"github.com/trawn3333/dinf/internal/enrich"
	"github.com/trawn3333/dinf/internal/fanout"
	"github.com/trawn3333/dinf/internal/infer"
	"github.com/trawn3333/dinf/internal/ipinfo"
	"github.com/trawn3333/dinf/internal/mail"
	"github.com/trawn3333/dinf/internal/model"
	"github.com/trawn3333/dinf/internal/normalize"
	"github.com/trawn3333/dinf/internal/priv"
	"github.com/trawn3333/dinf/internal/reach"
	"github.com/trawn3333/dinf/internal/stable"
	"github.com/trawn3333/dinf/internal/subdomain"
	"github.com/trawn3333/dinf/internal/summary"
	"github.com/trawn3333/dinf/internal/tlsx"
	"github.com/trawn3333/dinf/internal/web"
	"github.com/trawn3333/dinf/internal/whois"
)

// Run collects a report. A non-nil error means the run did not start.
func Run(ctx context.Context, cfg config.Config) (*model.Report, error) {
	domain, err := normalize.Domain(cfg.Domain)
	if err != nil {
		return nil, err
	}
	status := priv.Detect()
	if cfg.RequireRoot && !status.RawICMP {
		return nil, errString(priv.RequireRootError(status))
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	started := time.Now()
	rep := model.New(domain, cfg.Version, started)
	rep.Privileges = status.Model()
	rep.Options = model.RunOptions{
		Quick:        cfg.Quick,
		Timeout:      cfg.Timeout.String(),
		Concurrency:  cfg.Concurrency,
		Only:         cfg.OnlyList(),
		NoSubdomains: cfg.NoSubdomains,
		RequireRoot:  cfg.RequireRoot,
		Timestamps:   cfg.Timestamps,
		Resolvers:    []string{},
	}
	if w := priv.Warnings(status); len(w) > 0 {
		rep.Warnings = append(rep.Warnings, w...)
	}
	if s := priv.Skipped(status); len(s) > 0 {
		rep.Skipped = append(rep.Skipped, s...)
	}
	noteSkips(rep, cfg)

	res := dnsx.New(cfg.Resolvers)
	rep.Options.Resolvers = append([]string{}, res.Servers...)
	ua := "dinf/" + cfg.Version + " (+https://github.com/trawn3333/dinf)"

	var dnsSec *model.DNS
	if needDNS(cfg) {
		section, errs := dnsx.Inspect(ctx, res, domain)
		rep.Errors = append(rep.Errors, errs...)
		dnsSec = section
		if cfg.Collect("dns") {
			ax := dnsx.ProbeAXFR(ctx, res, domain, section.Records.NS)
			section.AXFR = ax
		} else {
			section.AXFR = model.AXFR{Status: "unavailable", Nameservers: []model.AXFRNS{}}
		}
	}

	var (
		rdap    *model.RDAP
		ctRes   ct.Result
		mailSec *model.Mail
		apexTLS *model.TLS
		mu      sync.Mutex
	)
	type task struct {
		name string
		fn   func()
	}
	var tasks []task
	if cfg.Collect("whois") {
		tasks = append(tasks, task{"whois", func() {
			got := whois.Lookup(ctx, domain)
			mu.Lock()
			rdap = &got
			mu.Unlock()
		}})
	}
	if collectSubs(cfg) && !cfg.Quick && !cfg.NoSubdomains {
		tasks = append(tasks, task{"ct", func() {
			got := ct.Lookup(ctx, domain)
			mu.Lock()
			ctRes = got
			mu.Unlock()
		}})
	}
	if dnsSec != nil && (cfg.Collect("mail") || cfg.Collect("services") || cfg.Collect("dns")) {
		tasks = append(tasks, task{"mail", func() {
			got := buildMail(ctx, res, domain, dnsSec, cfg)
			mu.Lock()
			mailSec = got
			mu.Unlock()
		}})
	}
	if dnsSec != nil && (cfg.Collect("tls") || collectSubs(cfg) || cfg.Collect("web")) {
		tasks = append(tasks, task{"tls", func() {
			got := tlsx.Probe(ctx, domain)
			mu.Lock()
			apexTLS = &got
			mu.Unlock()
		}})
	}
	fanout.Do(ctx, cfg.Concurrency, len(tasks), func(_ context.Context, i int) { tasks[i].fn() })

	var subs *model.Subdomains
	var names []nameHit
	if collectSubs(cfg) {
		subs, names = discover(ctx, res, domain, cfg, ctRes, apexTLS)
	}

	hosts := []model.Host{}
	var shodanOS []model.OSHint
	if cfg.Collect("reach") || cfg.Collect("web") || cfg.Collect("tls") {
		hosts, shodanOS = buildHosts(ctx, res, domain, cfg, status, dnsSec, mailSec, names)
	}

	var pages []model.Web
	var certs []model.TLS
	if cfg.Collect("web") {
		pages = probeWeb(ctx, domain, hosts, cfg, ua)
	}
	if cfg.Collect("tls") {
		certs = probeTLS(ctx, domain, hosts, apexTLS)
	}
	if cfg.Collect("mail") && mailSec != nil && !cfg.Quick {
		mailSec.SMTP = probeSMTP(ctx, mailSec)
	} else if mailSec != nil && mailSec.SMTP == nil {
		mailSec.SMTP = []model.SMTP{}
	}

	rep.DNS = dnsSec
	rep.Subdomains = subs
	rep.Mail = mailSec
	rep.RDAP = rdap
	if cfg.Collect("reach") {
		rep.Hosts = hosts
	}
	if cfg.Collect("web") {
		if pages == nil {
			pages = []model.Web{}
		}
		rep.Web = pages
	}
	if cfg.Collect("tls") {
		if certs == nil {
			certs = []model.TLS{}
		}
		rep.TLS = certs
	}
	if dnsSec != nil && (cfg.Collect("dns") || cfg.Collect("services")) && dnsSec.Records.Status.TXT.Status != model.StatusFailed {
		rep.ThirdParty = infer.Services(dnsSec.Records.TXT)
	}
	hints := append(osHints(ctx, hosts, pages, status), shodanOS...)
	if showOS(cfg) {
		if hints == nil {
			hints = []model.OSHint{}
		}
		rep.OSHints = hints
	}
	if cfg.Collect("summary") {
		snap := *rep
		if snap.Hosts == nil && len(hosts) > 0 && cfg.FullSummary() {
			snap.Hosts = hosts
		}
		if snap.OSHints == nil && cfg.FullSummary() {
			snap.OSHints = hints
		}
		sum := summary.Build(&snap, time.Now())
		rep.Summary = &sum
	}

	if !cfg.Show("dns") {
		rep.DNS = nil
	}
	if !cfg.Show("subdomains") {
		rep.Subdomains = nil
	}
	if !cfg.Show("reach") {
		rep.Hosts = nil
	}
	if !cfg.Show("web") {
		rep.Web = nil
	}
	if !cfg.Show("tls") {
		rep.TLS = nil
	}
	if !cfg.Show("mail") {
		rep.Mail = nil
	}
	if !cfg.Show("whois") {
		rep.RDAP = nil
	}
	if !cfg.Show("summary") {
		rep.Summary = nil
	}
	if !showServices(cfg) {
		rep.ThirdParty = nil
	}
	if !showOS(cfg) {
		rep.OSHints = nil
	}
	rep.ElapsedMS = stable.RoundMS(time.Since(started).Milliseconds())
	stable.Finish(rep)
	return rep, nil
}

func needDNS(cfg config.Config) bool {
	for _, s := range []string{"dns", "subdomains", "reach", "web", "tls", "mail", "services", "summary"} {
		if cfg.Collect(s) {
			return true
		}
	}
	return false
}

func collectSubs(cfg config.Config) bool {
	return cfg.Collect("subdomains") && !cfg.NoSubdomains
}

func showServices(cfg config.Config) bool {
	if len(cfg.Only) == 0 {
		return true
	}
	return cfg.Show("services") || cfg.Show("dns")
}

func showOS(cfg config.Config) bool {
	if len(cfg.Only) == 0 {
		return true
	}
	return cfg.Show("reach") || cfg.Show("web")
}

func noteSkips(rep *model.Report, cfg config.Config) {
	if cfg.NoSubdomains {
		rep.Skipped = append(rep.Skipped,
			model.Skipped{Check: "subdomain_wordlist", Reason: "--no-subdomains"},
			model.Skipped{Check: "certificate_transparency", Reason: "--no-subdomains"},
			model.Skipped{Check: "san_expansion", Reason: "--no-subdomains"},
		)
	} else if cfg.Quick {
		rep.Skipped = append(rep.Skipped,
			model.Skipped{Check: "subdomain_wordlist", Reason: "--quick"},
			model.Skipped{Check: "certificate_transparency", Reason: "--quick"},
		)
	}
	if cfg.Quick {
		rep.Skipped = append(rep.Skipped,
			model.Skipped{Check: "extended_port_scan", Reason: "--quick"},
			model.Skipped{Check: "smtp_banner", Reason: "--quick"},
			model.Skipped{Check: "mta_sts_fetch", Reason: "--quick"},
		)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

type nameHit struct {
	Name    string
	Sources []string
	IPs     []string
	CNAME   string
	Wild    bool
	Err     string
}

func discover(ctx context.Context, res *dnsx.Resolver, domain string, cfg config.Config, ctRes ct.Result, apex *model.TLS) (*model.Subdomains, []nameHit) {
	out := &model.Subdomains{
		WildcardIPs:             []string{},
		Names:                   []model.Subdomain{},
		CertificateTransparency: model.CTResult{Source: ctRes.Source, Retrieval: ctRes.Retrieval, Error: ctRes.Error},
		WildcardCertificate:     ctRes.WildcardCert,
	}
	if apex != nil {
		for _, san := range apex.SANs {
			if strings.HasPrefix(san, "*.") {
				out.WildcardCertificate = true
			}
		}
	}
	wildName := "dinf-" + randHex(4) + "." + domain
	wips, wcname, _ := res.Resolve(ctx, wildName)
	if len(wips) > 0 || wcname != "" {
		out.Wildcard = true
		out.WildcardIPs = wips
	}

	type srcName struct{ name, source string }
	var wanted []srcName
	seen := map[string][]string{}
	add := func(name, source string) {
		name = normalize.Host(strings.TrimPrefix(name, "*."))
		if !normalize.Under(name, domain) || name == domain {
			return
		}
		for _, s := range seen[name] {
			if s == source {
				return
			}
		}
		if _, ok := seen[name]; !ok {
			wanted = append(wanted, srcName{name, source})
		}
		seen[name] = append(seen[name], source)
	}
	add("www."+domain, "common")
	if !cfg.Quick {
		for _, label := range subdomain.Wordlist() {
			add(label+"."+domain, "wordlist")
		}
		ctNames := append([]string{}, ctRes.Names...)
		sort.Strings(ctNames)
		for _, name := range ctNames {
			if len(wanted) >= 160 {
				break
			}
			add(name, "ct")
		}
		if key := os.Getenv("SECURITYTRAILS_API_KEY"); key != "" {
			extra, err := enrich.SecurityTrails(ctx, domain, key)
			if err != nil {
				out.CertificateTransparency.Error = strings.TrimSpace(out.CertificateTransparency.Error + " " + err.Error())
			}
			for _, name := range extra {
				add(name, "securitytrails")
			}
		}
	}
	if apex != nil {
		for _, san := range apex.SANs {
			add(san, "san")
		}
	}
	out.Checked = len(wanted)
	resolved := make([]nameHit, len(wanted))
	fanout.Do(ctx, cfg.Concurrency, len(wanted), func(ctx context.Context, i int) {
		ips, cname, err := res.Resolve(ctx, wanted[i].name)
		hit := nameHit{
			Name:    wanted[i].name,
			Sources: seen[wanted[i].name],
			IPs:     ips,
			CNAME:   cname,
		}
		if err != nil {
			hit.Err = stable.SanitizeError(err.Error())
		}
		resolved[i] = hit
	})
	var kept []nameHit
	for _, hit := range resolved {
		if hit.Name == "" {
			continue
		}
		match := out.Wildcard && subdomain.Match(hit.IPs, hit.CNAME, out.WildcardIPs, wcname)
		onlyList := true
		for _, s := range hit.Sources {
			if s != "wordlist" && s != "common" {
				onlyList = false
			}
		}
		if hit.Err == "" && match && onlyList && normalize.Label(hit.Name) != "www" {
			out.WildcardSuppressed++
			continue
		}
		if hit.Err == "" && len(hit.IPs) == 0 {
			continue
		}
		hit.Wild = match
		kept = append(kept, hit)
	}
	sort.Slice(kept, func(i, j int) bool { return kept[i].Name < kept[j].Name })
	if len(kept) > 150 {
		kept = kept[:150]
	}
	for _, hit := range kept {
		st := model.StatusOK
		if hit.Err != "" {
			st = model.StatusFailed
		}
		if hit.IPs == nil {
			hit.IPs = []string{}
		}
		out.Names = append(out.Names, model.Subdomain{
			Name:          hit.Name,
			Sources:       hit.Sources,
			Resolved:      st == model.StatusOK && len(hit.IPs) > 0,
			WildcardMatch: hit.Wild,
			IPs:           hit.IPs,
			CNAME:         hit.CNAME,
			Status:        st,
			Error:         hit.Err,
		})
	}
	return out, kept
}

func buildMail(ctx context.Context, res *dnsx.Resolver, domain string, dnsSec *model.DNS, cfg config.Config) *model.Mail {
	m := &model.Mail{
		MX:     append([]model.MX{}, dnsSec.Records.MX...),
		SPF:    spfFromDNS(dnsSec),
		SMTP:   []model.SMTP{},
		DKIM:   model.DKIM{Checked: mail.DKIMSelectors(), Records: []model.DKIMRec{}},
		MTASTS: model.MTASTS{MX: []string{}},
		TLSRPT: model.TLSRPT{RUA: []string{}},
	}
	if m.MX == nil {
		m.MX = []model.MX{}
	}
	real := false
	null := false
	for _, mx := range m.MX {
		if mx.Null {
			null = true
		} else if mx.Host != "" && mx.Host != "." {
			real = true
		}
	}
	m.NullMX = null && !real
	if m.SPF.IncludeRecords == nil {
		m.SPF.IncludeRecords = []model.Include{}
	}
	var includes []model.Include
	limit := len(m.SPF.Includes)
	if limit > 8 {
		limit = 8
	}
	includes = make([]model.Include, limit)
	fanout.Do(ctx, cfg.Concurrency, limit, func(ctx context.Context, i int) {
		name := m.SPF.Includes[i]
		txts, err := res.LookupTXT(ctx, name)
		item := model.Include{Domain: name}
		if err != nil {
			item.Error = err.Error()
		} else {
			for _, t := range txts {
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
					item.Record = t
					break
				}
			}
		}
		includes[i] = item
	})
	m.SPF.IncludeRecords = includes
	hosts := make([]string, 0, len(m.MX))
	for _, mx := range m.MX {
		if !mx.Null {
			hosts = append(hosts, mx.Host)
		}
	}
	m.Provider = mail.MailProvider(hosts, m.SPF.Includes, m.NullMX)

	txts, err := res.LookupTXT(ctx, "_dmarc."+domain)
	if err != nil {
		m.DMARC = mail.ParseDMARCRecords(nil)
		m.DMARC.Retrieval = model.StatusFailed
		m.DMARC.Error = stable.SanitizeError(err.Error())
	} else {
		m.DMARC = mail.ParseDMARCRecords(txts)
		if m.DMARC.Present {
			m.DMARC.Retrieval = model.StatusOK
		} else {
			m.DMARC.Retrieval = model.StatusEmpty
		}
	}
	sels := mail.DKIMSelectors()
	found := make([]model.DKIMRec, len(sels))
	oksel := make([]bool, len(sels))
	fanout.Do(ctx, cfg.Concurrency, len(sels), func(ctx context.Context, i int) {
		qname := sels[i] + "._domainkey." + domain
		msg, _, err := res.Exchange(ctx, qname, dns.TypeTXT)
		if err != nil || msg == nil {
			msgText := "no response"
			if err != nil {
				msgText = stable.SanitizeError(err.Error())
			}
			found[i] = model.DKIMRec{Selector: sels[i], Status: model.StatusFailed, Error: msgText}
			return
		}
		var rec string
		for _, rr := range msg.Answer {
			switch v := rr.(type) {
			case *dns.TXT:
				rec = strings.Join(v.Txt, "")
			case *dns.CNAME:
				if rec == "" {
					rec = "CNAME " + normalize.Host(v.Target)
				}
			}
		}
		if rec == "" {
			return
		}
		if !mail.UsableDKIM(rec) {
			oksel[i] = false
			found[i] = model.DKIMRec{Selector: sels[i], Record: rec}
			return
		}
		found[i] = model.DKIMRec{Selector: sels[i], Record: rec, Status: model.StatusOK}
		oksel[i] = true
	})
	for i, ok := range oksel {
		if found[i].Status == model.StatusFailed {
			m.DKIM.Records = append(m.DKIM.Records, found[i])
			continue
		}
		if ok {
			m.DKIM.Records = append(m.DKIM.Records, found[i])
			continue
		}
		if found[i].Record != "" {
			m.DKIM.Empty++
		}
	}
	if sts, err := res.LookupTXT(ctx, "_mta-sts."+domain); err != nil {
		m.MTASTS.Retrieval = model.StatusFailed
		m.MTASTS.Error = stable.SanitizeError(err.Error())
	} else if len(sts) == 0 {
		m.MTASTS.Retrieval = model.StatusEmpty
	} else {
		for _, t := range sts {
			if _, ok := mail.ParseMTASTSTXT(t); ok {
				if cfg.Quick {
					m.MTASTS.Present = true
					m.MTASTS.TXT = t
					if id, ok := mail.ParseMTASTSTXT(t); ok {
						m.MTASTS.ID = id
					}
				} else {
					m.MTASTS = mail.FetchMTASTS(ctx, domain, t)
				}
				m.MTASTS.Retrieval = model.StatusOK
				break
			}
		}
		if m.MTASTS.Retrieval == "" {
			m.MTASTS.Retrieval = model.StatusEmpty
		}
	}
	if rpt, err := res.LookupTXT(ctx, "_smtp._tls."+domain); err != nil {
		m.TLSRPT.Retrieval = model.StatusFailed
		m.TLSRPT.Error = stable.SanitizeError(err.Error())
	} else if len(rpt) == 0 {
		m.TLSRPT.Retrieval = model.StatusEmpty
	} else {
		for _, t := range rpt {
			parsed := mail.ParseTLSRPT(t)
			if parsed.Present {
				m.TLSRPT = parsed
				m.TLSRPT.Retrieval = model.StatusOK
				break
			}
		}
		if m.TLSRPT.Retrieval == "" {
			m.TLSRPT.Retrieval = model.StatusEmpty
		}
	}
	if bimi, err := res.LookupTXT(ctx, "default._bimi."+domain); err != nil {
		m.BIMI.Retrieval = model.StatusFailed
		m.BIMI.Error = stable.SanitizeError(err.Error())
	} else if len(bimi) == 0 {
		m.BIMI.Retrieval = model.StatusEmpty
	} else {
		for _, t := range bimi {
			parsed := mail.ParseBIMI(t)
			if parsed.Present {
				m.BIMI = parsed
				m.BIMI.Retrieval = model.StatusOK
				break
			}
		}
		if m.BIMI.Retrieval == "" {
			m.BIMI.Retrieval = model.StatusEmpty
		}
	}
	return m
}

func spfFromDNS(dnsSec *model.DNS) model.SPF {
	if dnsSec.Records.Status.TXT.Status == model.StatusFailed {
		spf := mail.ParseSPFRecords(nil)
		spf.Retrieval = model.StatusFailed
		spf.Error = dnsSec.Records.Status.TXT.Error
		return spf
	}
	spf := mail.ParseSPFRecords(dnsSec.Records.TXT)
	if spf.Present {
		spf.Retrieval = model.StatusOK
	} else {
		spf.Retrieval = model.StatusEmpty
	}
	return spf
}

func buildHosts(ctx context.Context, res *dnsx.Resolver, domain string, cfg config.Config, st priv.Status, dnsSec *model.DNS, mailSec *model.Mail, names []nameHit) ([]model.Host, []model.OSHint) {
	type spec struct {
		name string
		role string
		ips  []string
	}
	var specs []spec
	if dnsSec != nil {
		ips := append(append([]string{}, dnsSec.Records.A...), dnsSec.Records.AAAA...)
		specs = append(specs, spec{name: domain, role: "apex", ips: ips})
	} else {
		ips, _, _ := res.Resolve(ctx, domain)
		specs = append(specs, spec{name: domain, role: "apex", ips: ips})
	}
	have := map[string]bool{domain: true}
	priority := []string{"www", "api", "app", "mail", "blog", "dev", "staging", "vpn", "admin", "status"}
	var rest []nameHit
	byLabel := map[string]nameHit{}
	for _, n := range names {
		if !n.Wild && len(n.IPs) > 0 {
			byLabel[normalize.Label(n.Name)] = n
		} else if normalize.Label(n.Name) == "www" && len(n.IPs) > 0 {
			byLabel["www"] = n
		}
	}
	for _, label := range priority {
		n, ok := byLabel[label]
		if !ok || have[n.Name] {
			continue
		}
		role := "subdomain"
		if label == "mail" {
			role = "mail"
		}
		specs = append(specs, spec{name: n.Name, role: role, ips: n.IPs})
		have[n.Name] = true
	}
	for _, n := range names {
		if have[n.Name] || n.Wild || len(n.IPs) == 0 {
			continue
		}
		rest = append(rest, n)
	}
	sort.Slice(rest, func(i, j int) bool { return rest[i].Name < rest[j].Name })
	for _, n := range rest {
		if len(specs) >= 8 {
			break
		}
		specs = append(specs, spec{name: n.Name, role: "subdomain", ips: n.IPs})
		have[n.Name] = true
	}
	if mailSec != nil && (cfg.Collect("mail") || cfg.Collect("reach")) {
		added := 0
		for _, mx := range mailSec.MX {
			if mx.Null || mx.Host == "" || have[mx.Host] || added >= 2 {
				continue
			}
			specs = append(specs, spec{name: mx.Host, role: "mx", ips: mx.IPs})
			have[mx.Host] = true
			added++
		}
	}
	if len(specs) > 10 {
		specs = specs[:10]
	}
	ports := reach.WebPorts
	if cfg.Collect("reach") && !cfg.Quick {
		ports = reach.CommonPorts
	} else if !cfg.Collect("reach") && !cfg.Collect("web") && !cfg.Collect("tls") {
		ports = nil
	}
	hosts := make([]model.Host, len(specs))
	fanout.Do(ctx, cfg.Concurrency, len(specs), func(ctx context.Context, i int) {
		h := model.Host{Name: specs[i].name, Role: specs[i].role, IPs: []model.IP{}, Ports: []model.Port{}}
		ips := specs[i].ips
		if len(ips) == 0 {
			got, _, _ := res.Resolve(ctx, specs[i].name)
			ips = got
		}
		for _, ip := range ips {
			item := model.IP{Address: ip, Private: ipinfo.IsNonPublic(net.ParseIP(ip))}
			if cfg.Collect("reach") {
				item = ipinfo.Lookup(ctx, res, ip)
			}
			h.IPs = append(h.IPs, item)
		}
		if len(ports) > 0 && len(ips) > 0 {
			h.Ports = reach.Scan(ctx, ips[0], ports, 1200*time.Millisecond)
		}
		hosts[i] = h
	})
	if cfg.Collect("reach") && st.ICMPMode != "unavailable" {
		type target struct{ idx, ipIdx int }
		var targets []target
		seen := map[string]struct{}{}
		for i := range hosts {
			for j := range hosts[i].IPs {
				ip := hosts[i].IPs[j].Address
				if hosts[i].IPs[j].Private {
					continue
				}
				if _, ok := seen[ip]; ok {
					continue
				}
				seen[ip] = struct{}{}
				targets = append(targets, target{i, j})
				if len(targets) >= 6 {
					break
				}
			}
			if len(targets) >= 6 {
				break
			}
		}
		pings := make([]*model.Ping, len(targets))
		fanout.Do(ctx, 4, len(targets), func(ctx context.Context, i int) {
			mode := st.ICMPMode
			got, err := reach.Ping(ctx, hosts[targets[i].idx].IPs[targets[i].ipIdx].Address, mode, 2*time.Second)
			if err != nil && got.Error == "" {
				got.Error = err.Error()
			}
			pings[i] = &got
		})
		byIP := map[string]*model.Ping{}
		for i, t := range targets {
			byIP[hosts[t.idx].IPs[t.ipIdx].Address] = pings[i]
		}
		for i := range hosts {
			for _, ip := range hosts[i].IPs {
				if p := byIP[ip.Address]; p != nil {
					cp := *p
					hosts[i].Ping = &cp
					break
				}
			}
		}
	}
	var extra []model.OSHint
	if key := os.Getenv("SHODAN_API_KEY"); key != "" && cfg.Collect("reach") && !cfg.Quick {
		n := 0
		for i := range hosts {
			for j := range hosts[i].IPs {
				if n >= 4 || hosts[i].IPs[j].Private {
					continue
				}
				n++
				info, err := enrich.ShodanHost(ctx, hosts[i].IPs[j].Address, key)
				if err != nil {
					continue
				}
				if hosts[i].IPs[j].ASName == "" && info.Org != "" {
					hosts[i].IPs[j].ASName = info.Org
				}
				if hosts[i].IPs[j].Country == "" {
					hosts[i].IPs[j].Country = info.Country
				}
				if info.OS != "" {
					extra = append(extra, model.OSHint{
						Host:       hosts[i].Name,
						Guess:      info.OS,
						Confidence: "medium",
						Source:     "shodan",
						Evidence:   "Shodan reports this OS for " + hosts[i].IPs[j].Address,
					})
				}
			}
		}
	}
	return hosts, extra
}

func probeWeb(ctx context.Context, domain string, hosts []model.Host, cfg config.Config, ua string) []model.Web {
	client := web.Client()
	var targets []string
	seen := map[string]bool{}
	add := func(name string) {
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		targets = append(targets, name)
	}
	add(domain)
	for _, h := range hosts {
		if h.Name == domain {
			continue
		}
		if portOpen(h, 443) || portOpen(h, 80) || portOpen(h, 8080) || portOpen(h, 8443) {
			add(h.Name)
		}
		if len(targets) >= 6 {
			break
		}
	}
	pages := make([]model.Web, len(targets))
	fanout.Do(ctx, min(cfg.Concurrency, 6), len(targets), func(ctx context.Context, i int) {
		pages[i] = web.Probe(ctx, client, targets[i], ua, targets[i] == domain)
	})
	return pages
}

func probeTLS(ctx context.Context, domain string, hosts []model.Host, apex *model.TLS) []model.TLS {
	var out []model.TLS
	if apex != nil && apex.Host == domain {
		out = append(out, *apex)
	}
	for _, h := range hosts {
		if h.Name == domain {
			if apex == nil {
				got := tlsx.Probe(ctx, domain)
				out = append(out, got)
			}
			continue
		}
		if !portOpen(h, 443) && !portOpen(h, 8443) {
			continue
		}
		if len(out) >= 5 {
			break
		}
		out = append(out, tlsx.Probe(ctx, h.Name))
	}
	if out == nil {
		return []model.TLS{}
	}
	return out
}

func probeSMTP(ctx context.Context, m *model.Mail) []model.SMTP {
	var hosts []string
	for _, mx := range m.MX {
		if mx.Null || mx.Host == "" || mx.Host == "." {
			continue
		}
		hosts = append(hosts, mx.Host)
		if len(hosts) == 2 {
			break
		}
	}
	out := make([]model.SMTP, len(hosts))
	fanout.Do(ctx, 2, len(hosts), func(ctx context.Context, i int) {
		out[i] = mail.SMTPCheck(ctx, hosts[i])
	})
	if out == nil {
		return []model.SMTP{}
	}
	return out
}

func osHints(ctx context.Context, hosts []model.Host, pages []model.Web, st priv.Status) []model.OSHint {
	var out []model.OSHint
	seen := map[string]bool{}
	add := func(host string, g infer.OSGuess, source string) {
		if !g.OK {
			return
		}
		key := host + "|" + source + "|" + g.Guess
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, model.OSHint{
			Host: host, Guess: g.Guess, Confidence: g.Confidence, Source: source, Evidence: g.Evidence,
		})
	}
	for _, page := range pages {
		add(page.Host, infer.ServerHeader(page.Server), "server_header")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	n := 0
	for _, h := range hosts {
		if n >= 4 || !portOpen(h, 22) || len(h.IPs) == 0 {
			continue
		}
		banner, err := reach.Banner(ctx, h.IPs[0].Address, 22, 2*time.Second)
		if err != nil {
			continue
		}
		line := strings.TrimSpace(strings.Split(banner, "\n")[0])
		add(h.Name, infer.SSH(line), "ssh_banner")
		n++
	}
	if st.TTLObservable {
		for _, h := range hosts {
			if h.Ping != nil && h.Ping.TTL > 0 {
				add(h.Name, infer.TTL(h.Ping.TTL), "ttl")
			}
		}
	}
	if out == nil {
		return []model.OSHint{}
	}
	return out
}

func portOpen(h model.Host, port int) bool {
	for _, p := range h.Ports {
		if p.Port == port && p.Open {
			return true
		}
	}
	return false
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "0000"
	}
	return hex.EncodeToString(b)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	if a < 1 {
		return 1
	}
	return b
}
