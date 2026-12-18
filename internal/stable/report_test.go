package stable

import (
	"encoding/json"
	"testing"

	"github.com/trawn3333/dinf/internal/model"
)

func TestFinishDeterministic(t *testing.T) {
	build := func() *model.Report {
		return &model.Report{
			SchemaVersion: model.SchemaVersion,
			Domain:        "example.com",
			ElapsedMS:     1030,
			Warnings: []model.Warning{
				{Code: "b", Check: "z", Message: "second"},
				{Code: "a", Check: "a", Message: "first"},
			},
			Errors: []model.CheckError{
				{Check: "dns:txt", Message: "read tcp 10.0.0.1:9->1.1.1.1:53: i/o timeout"},
				{Check: "dns:a", Message: "timeout"},
			},
			Skipped: []model.Skipped{{Check: "ttl_os_hint"}, {Check: "icmp_ping"}},
			DNS: &model.DNS{Records: model.Records{
				A:    []string{"172.0.0.2", "1.2.3.4"},
				AAAA: []string{"2001:db8::2", "2001:db8::1"},
				TXT:  []string{"b", "a"},
				NS:   []model.NS{{Host: "b.ns", IPs: []string{"9.9.9.9", "1.1.1.1"}}, {Host: "a.ns", IPs: []string{"8.8.8.8"}}},
				MX:   []model.MX{{Preference: 20, Host: "b.mx"}, {Preference: 10, Host: "a.mx"}},
			}},
			Subdomains: &model.Subdomains{Names: []model.Subdomain{
				{Name: "www.example.com", Sources: []string{"wordlist", "common"}, IPs: []string{"2.2.2.2", "1.1.1.1"}, Status: model.StatusOK},
				{Name: "api.example.com", Sources: []string{"ct"}, IPs: []string{"3.3.3.3"}, Status: model.StatusOK},
			}},
			Hosts: []model.Host{
				{Name: "www.example.com", Role: "subdomain", Ports: []model.Port{{Port: 443, LatencyMS: 37}, {Port: 80, LatencyMS: 10}}},
				{Name: "example.com", Role: "apex", IPs: []model.IP{{Address: "9.9.9.9"}, {Address: "1.1.1.1"}}, Ports: []model.Port{{Port: 443, LatencyMS: 80}}},
			},
			ThirdParty: []model.Service{{Name: "Stripe", Record: "b"}, {Name: "Apple", Record: "a"}},
			Summary:    &model.Summary{Stack: []string{"nginx", "Cloudflare"}, Hosting: []string{"Mail: X", "DNS: Y"}, Findings: []model.Finding{{Severity: "info", Title: "b"}, {Severity: "high", Title: "a"}}},
		}
	}
	a := build()
	b := build()
	Finish(a)
	Finish(b)
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	if string(ab) != string(bb) {
		t.Fatalf("not deterministic")
	}
	if a.ElapsedMS != 1050 {
		t.Fatalf("elapsed %d", a.ElapsedMS)
	}
	if a.DNS.Records.A[0] != "1.2.3.4" || a.DNS.Records.NS[0].Host != "a.ns" || a.DNS.Records.NS[1].IPs[0] != "1.1.1.1" {
		t.Fatalf("dns sort %+v", a.DNS.Records)
	}
	if a.Hosts[0].Role != "apex" || a.Hosts[0].Ports[0].LatencyMS != 100 {
		t.Fatalf("hosts %+v", a.Hosts)
	}
	if a.Errors[1].Message != "read tcp 1.1.1.1:53: i/o timeout" {
		t.Fatalf("sanitized %q", a.Errors[1].Message)
	}
	if a.Summary.Findings[0].Severity != "high" || a.Summary.Stack[0] != "Cloudflare" {
		t.Fatalf("summary %+v", a.Summary)
	}
	if a.ThirdParty[0].Name != "Apple" || a.Subdomains.Names[0].Name != "api.example.com" {
		t.Fatal("list order")
	}
}
