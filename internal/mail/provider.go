package mail

import (
	"sort"
	"strings"

	"github.com/trawn3333/dinf/internal/model"
	"github.com/trawn3333/dinf/internal/normalize"
)

type mxRule struct {
	Pattern string
	Name    string
}

var mxRules = []mxRule{
	{"aspmx.l.google.com", "Google Workspace"},
	{".googlemail.com", "Google Workspace"},
	{"smtp.google.com", "Google Workspace"},
	{".protection.outlook.com", "Microsoft 365"},
	{".olc.protection.outlook.com", "Microsoft 365"},
	{".protonmail.ch", "Proton Mail"},
	{".protonmail.com", "Proton Mail"},
	{".proton.me", "Proton Mail"},
	{".zoho.com", "Zoho Mail"},
	{".zoho.eu", "Zoho Mail"},
	{".zoho.in", "Zoho Mail"},
	{".messagingengine.com", "Fastmail"},
	{".mimecast.com", "Mimecast"},
	{".pphosted.com", "Proofpoint"},
	{".ppe-hosted.com", "Proofpoint"},
	{".emailsrvr.com", "Rackspace"},
	{".secureserver.net", "GoDaddy"},
	{".titan.email", "Titan Email"},
	{".icloud.com", "Apple iCloud"},
	{".mail.me.com", "Apple iCloud"},
	{".yahoodns.net", "Yahoo"},
	{"mx-aol.mail.gm0.yahoodns.net", "Yahoo"},
	{".migadu.com", "Migadu"},
	{".privateemail.com", "Namecheap Private Email"},
	{".improvmx.com", "ImprovMX"},
	{".forwardemail.net", "Forward Email"},
	{".mxrouting.net", "MXrouting"},
	{".iphmx.com", "Cisco Secure Email"},
	{".barracudanetworks.com", "Barracuda"},
	{".sendgrid.net", "SendGrid"},
	{".mailgun.org", "Mailgun"},
	{"inbound-smtp.", "Amazon SES"},
	{".ovh.net", "OVH"},
	{".yandex.net", "Yandex"},
	{".yandex.ru", "Yandex"},
	{".hostedemail.com", "OpenSRS"},
	{".emailservice.io", "EmailService"},
	{".wordpress.org", "Automattic"},
	{".automattic.com", "Automattic"},
}

var spfHints = []mxRule{
	{"_spf.google.com", "Google Workspace"},
	{"spf.protection.outlook.com", "Microsoft 365"},
	{"spf.protonmail.ch", "Proton Mail"},
	{"zoho.com", "Zoho Mail"},
	{"spf.messagelabs.com", "Symantec"},
	{"sendgrid.net", "SendGrid"},
	{"mailgun.org", "Mailgun"},
	{"amazonses.com", "Amazon SES"},
	{"spf.mandrillapp.com", "Mailchimp Transactional"},
}

func matchMX(host string) string {
	host = normalize.Host(host)
	for _, rule := range mxRules {
		pat := strings.ToLower(rule.Pattern)
		if strings.HasPrefix(pat, ".") {
			if strings.HasSuffix(host, pat) {
				return rule.Name
			}
			continue
		}
		if strings.Contains(host, pat) {
			return rule.Name
		}
	}
	return ""
}

// MailProvider infers the mailbox host from MX names, then from SPF includes.
func MailProvider(mxHosts []string, spfIncludes []string, nullMX bool) model.Inference {
	if nullMX {
		return model.Inference{Name: "none", Confidence: "high", Evidence: "null MX"}
	}
	var clean []string
	for _, h := range mxHosts {
		h = normalize.Host(h)
		if h == "" || h == "." {
			continue
		}
		clean = append(clean, h)
	}
	if len(clean) == 0 {
		if name, ev := fromSPF(spfIncludes); name != "" {
			return model.Inference{Name: name, Confidence: "low", Evidence: "SPF include " + ev}
		}
		return model.Inference{Name: "none", Confidence: "high", Evidence: "no MX"}
	}
	seen := map[string]struct{}{}
	var order []string
	unknown := 0
	for _, h := range clean {
		name := matchMX(h)
		if name == "" {
			unknown++
			continue
		}
		if _, ok := seen[name]; !ok {
			order = append(order, name)
			seen[name] = struct{}{}
		}
	}
	sort.Strings(order)
	ev := strings.Join(clean, ", ")
	switch {
	case len(order) == 0:
		if name, se := fromSPF(spfIncludes); name != "" {
			return model.Inference{Name: name, Confidence: "low", Evidence: "MX " + ev + "; SPF include " + se}
		}
		return model.Inference{Name: "unknown", Confidence: "low", Evidence: ev}
	case len(order) == 1 && unknown == 0:
		return model.Inference{Name: order[0], Confidence: "high", Evidence: ev}
	default:
		return model.Inference{Name: strings.Join(order, ", "), Confidence: "medium", Evidence: ev}
	}
}

func fromSPF(includes []string) (string, string) {
	for _, inc := range includes {
		h := normalize.Host(inc)
		for _, rule := range spfHints {
			if strings.Contains(h, strings.ToLower(rule.Pattern)) {
				return rule.Name, h
			}
		}
	}
	return "", ""
}
