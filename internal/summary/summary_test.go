package summary

import (
	"strings"
	"testing"
	"time"

	"github.com/trawn3333/dinf/internal/model"
)

func TestPlaceholderAndHSTS(t *testing.T) {
	rep := &model.Report{
		Domain: "example.com",
		DNS: &model.DNS{
			Provider: model.Inference{Name: "Cloudflare", Confidence: "high"},
			DNSSEC:   model.DNSSEC{Signed: true},
			AXFR:     model.AXFR{Status: "refused"},
			Records:  model.EmptyRecords(),
		},
		Mail: &model.Mail{
			NullMX:   true,
			MX:       []model.MX{{Host: ".", Null: true}},
			Provider: model.Inference{Name: "none", Confidence: "high"},
			SPF:      model.SPF{Present: true, Valid: true, HasAll: true, All: "fail", Records: []string{"v=spf1 -all"}},
			DMARC:    model.DMARC{},
			DKIM:     model.DKIM{Checked: []string{"google"}, Records: []model.DKIMRec{}},
		},
		Web: []model.Web{{
			Host:     "example.com",
			URL:      "https://example.com/",
			FinalURL: "https://example.com/",
			Status:   200,
			Title:    "Example Domain",
			SecurityHeaders: map[string]model.SecHeader{
				"strict-transport-security": {Present: false},
				"content-security-policy":   {Present: false},
				"x-frame-options":           {Present: false},
				"x-content-type-options":    {Present: false},
			},
		}},
	}
	sum := Build(rep, time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC))
	if sum.Purpose != "placeholder" {
		t.Fatalf("purpose %s", sum.Purpose)
	}
	if strings.Contains(strings.ToLower(sum.Narrative), "dmarc") && strings.Contains(sum.Narrative, "No DMARC") {
		t.Fatalf("narrative should not scold null-mx for dmarc: %s", sum.Narrative)
	}
	if !hasFinding(sum, "low", "HSTS") {
		t.Fatalf("findings %+v", sum.Findings)
	}
	if hasFinding(sum, "medium", "DMARC") || hasFinding(sum, "high", "Zone") {
		t.Fatalf("unexpected findings %+v", sum.Findings)
	}
}

func TestPlusAllAndAXFR(t *testing.T) {
	rep := &model.Report{
		Domain: "mail.example",
		DNS:    &model.DNS{AXFR: model.AXFR{Status: "allowed"}, DNSSEC: model.DNSSEC{Signed: true}, Records: model.EmptyRecords()},
		Mail: &model.Mail{
			MX:       []model.MX{{Preference: 10, Host: "aspmx.l.google.com"}},
			Provider: model.Inference{Name: "Google Workspace", Confidence: "high"},
			SPF:      model.SPF{Present: true, Valid: true, HasAll: true, All: "pass"},
			DMARC:    model.DMARC{Present: true, Valid: true, Policy: "reject"},
		},
	}
	sum := Build(rep, time.Now())
	if !hasFinding(sum, "high", "SPF +all") || !hasFinding(sum, "high", "Zone transfer") {
		t.Fatalf("%+v", sum.Findings)
	}
}

func TestPurposeSignals(t *testing.T) {
	shop := &model.Report{Domain: "shop.example", Web: []model.Web{{Host: "shop.example", Status: 200, Title: "Store", Excerpt: "cart", Technologies: []model.Technology{{Name: "WooCommerce", Category: "cms"}, {Name: "WordPress", Category: "cms"}}}}}
	if Build(shop, time.Now()).Purpose != "ecommerce" {
		t.Fatal(Build(shop, time.Now()).Purpose)
	}
	wp := &model.Report{Domain: "blog.example", Web: []model.Web{{Host: "blog.example", Status: 200, Title: "Blog", Technologies: []model.Technology{{Name: "WordPress", Category: "cms"}}}}}
	if Build(wp, time.Now()).Purpose != "marketing_site" {
		t.Fatal(Build(wp, time.Now()).Purpose)
	}
	app := &model.Report{Domain: "app.example", Web: []model.Web{{Host: "app.example", Status: 200, Title: "App", Technologies: []model.Technology{{Name: "React", Category: "javascript"}}}, {Host: "blog.app.example", Status: 200, Technologies: []model.Technology{{Name: "WordPress", Category: "cms"}}}}, Subdomains: &model.Subdomains{Names: []model.Subdomain{{Name: "api.app.example", Resolved: true}}}}
	if Build(app, time.Now()).Purpose != "web_application" {
		t.Fatal(Build(app, time.Now()).Purpose)
	}
	park := &model.Report{Domain: "buy.example", Web: []model.Web{{Host: "buy.example", Status: 200, Title: "This domain is for sale"}}}
	if Build(park, time.Now()).Purpose != "parked" {
		t.Fatal(Build(park, time.Now()).Purpose)
	}
}

func TestSPFAllWithIncludesIsNotAFinding(t *testing.T) {
	rep := &model.Report{
		Domain: "wp.example",
		Mail: &model.Mail{
			MX:    []model.MX{{Host: "smtp1.wordpress.org"}},
			SPF:   model.SPF{Present: true, Valid: true, HasAll: true, All: "fail", Includes: []string{"helpscoutemail.com"}},
			DMARC: model.DMARC{Present: true, Valid: true, Policy: "reject"},
			DKIM:  model.DKIM{Records: []model.DKIMRec{{Selector: "default"}}},
		},
	}
	sum := Build(rep, time.Now())
	if hasFinding(sum, "low", "SPF -all") {
		t.Fatalf("%+v", sum.Findings)
	}
}

func TestExpiredCert(t *testing.T) {
	rep := &model.Report{
		Domain: "old.example",
		TLS: []model.TLS{{
			Host:     "old.example",
			NotAfter: "2020-01-01T00:00:00Z",
		}},
	}
	sum := Build(rep, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if !hasFinding(sum, "high", "expired") {
		t.Fatalf("%+v", sum.Findings)
	}
}

func hasFinding(s model.Summary, sev, sub string) bool {
	for _, f := range s.Findings {
		if f.Severity == sev && strings.Contains(f.Title, sub) {
			return true
		}
	}
	return false
}
