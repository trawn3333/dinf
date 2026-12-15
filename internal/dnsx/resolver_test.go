package dnsx

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestResolverLocal(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := dns.NewServeMux()
	mux.HandleFunc("example.com.", func(w dns.ResponseWriter, req *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(req)
		q := req.Question[0]
		switch q.Qtype {
		case dns.TypeA:
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("192.0.2.10"),
			})
		case dns.TypeMX:
			m.Answer = append(m.Answer, &dns.MX{
				Hdr:        dns.RR_Header{Name: q.Name, Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: 60},
				Preference: 0,
				Mx:         ".",
			})
		case dns.TypeTXT:
			m.Answer = append(m.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
				Txt: []string{"v=spf1", " -all"},
			})
		default:
			m.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(m)
	})
	srv := &dns.Server{PacketConn: pc, Handler: mux}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })

	r := &Resolver{Servers: []string{pc.LocalAddr().String()}, Timeout: time.Second}
	ctx := context.Background()
	ips, _, err := r.Resolve(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 || ips[0] != "192.0.2.10" {
		t.Fatalf("ips %v", ips)
	}
	txts, err := r.LookupTXT(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(txts) != 1 || txts[0] != "v=spf1 -all" {
		t.Fatalf("txt %q", txts)
	}
	section, errs := Inspect(ctx, r, "example.com")
	if len(errs) != 0 && section.Records.A == nil {
		t.Fatal(errs)
	}
	if len(section.Records.MX) != 1 || !section.Records.MX[0].Null {
		t.Fatalf("mx %+v", section.Records.MX)
	}
	if len(section.Records.A) != 1 || section.Records.A[0] != "192.0.2.10" {
		t.Fatalf("a %v", section.Records.A)
	}
}
