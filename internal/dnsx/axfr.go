package dnsx

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/trawn3333/dinf/internal/model"
	"github.com/trawn3333/dinf/internal/normalize"
)

// ProbeAXFR attempts one zone transfer per nameserver address.
// Record contents are counted and discarded.
func ProbeAXFR(ctx context.Context, r *Resolver, domain string, ns []model.NS) model.AXFR {
	out := model.AXFR{Status: "unavailable", Nameservers: []model.AXFRNS{}}
	type target struct{ name, addr string }
	var targets []target
	for _, n := range ns {
		ips := n.IPs
		if len(ips) == 0 && r != nil && n.Host != "" {
			got, _, err := r.Resolve(ctx, n.Host)
			if err == nil {
				ips = got
			}
		}
		var v4 string
		for _, ip := range ips {
			parsed := net.ParseIP(ip)
			if parsed != nil && parsed.To4() != nil {
				v4 = ip
				break
			}
		}
		if v4 == "" {
			targets = append(targets, target{name: n.Host})
		} else {
			targets = append(targets, target{name: n.Host, addr: v4})
		}
		if len(targets) >= 4 {
			break
		}
	}
	if len(targets) == 0 {
		return out
	}
	allowed, refused, other := 0, 0, 0
	for _, tg := range targets {
		if ctx.Err() != nil {
			break
		}
		res := oneAXFR(ctx, domain, tg.name, tg.addr)
		out.Nameservers = append(out.Nameservers, res)
		switch res.Status {
		case "allowed":
			allowed++
		case "refused":
			refused++
		default:
			other++
		}
	}
	switch {
	case allowed > 0 && refused > 0:
		out.Status = "mixed"
	case allowed > 0:
		out.Status = "allowed"
	case refused > 0:
		out.Status = "refused"
	default:
		out.Status = "unavailable"
	}
	return out
}

func oneAXFR(ctx context.Context, zone, nsName, addr string) model.AXFRNS {
	res := model.AXFRNS{Nameserver: normalize.Host(nsName), Address: addr, Status: "failed"}
	if addr == "" {
		res.Status = "failed"
		res.Error = "nameserver address unknown"
		return res
	}
	t := &dns.Transfer{
		DialTimeout: 4 * time.Second,
		ReadTimeout: 4 * time.Second,
	}
	m := new(dns.Msg)
	m.SetAxfr(dns.Fqdn(zone))
	ch, err := t.In(m, net.JoinHostPort(addr, "53"))
	if err != nil {
		res.Status = classifyAXFR(err, 0)
		res.Error = err.Error()
		return res
	}
	timer := time.NewTimer(4 * time.Second)
	defer timer.Stop()
	count := 0
	var xerr error
loop:
	for {
		select {
		case env, ok := <-ch:
			if !ok {
				break loop
			}
			if env.Error != nil {
				xerr = env.Error
				if len(env.RR) > 0 {
					count += len(env.RR)
				}
				break loop
			}
			count += len(env.RR)
			if count > 2000 {
				res.Truncated = true
				break loop
			}
		case <-timer.C:
			xerr = context.DeadlineExceeded
			break loop
		case <-ctx.Done():
			xerr = ctx.Err()
			break loop
		}
	}
	res.RecordCount = count
	res.Status = classifyAXFR(xerr, count)
	if xerr != nil && res.Status != "allowed" {
		res.Error = xerr.Error()
	}
	return res
}

func classifyAXFR(err error, records int) string {
	if records > 0 && (err == nil || records > 1) {
		return "allowed"
	}
	if err == nil {
		return "failed"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "refused"), strings.Contains(msg, "notauth"), strings.Contains(msg, "not auth"),
		strings.Contains(msg, "connection reset"), strings.Contains(msg, "eof"), strings.Contains(msg, "broken pipe"):
		return "refused"
	case strings.Contains(msg, "timeout"), strings.Contains(msg, "deadline"), strings.Contains(msg, "i/o timeout"):
		return "timeout"
	default:
		if records > 0 {
			return "allowed"
		}
		return "failed"
	}
}
