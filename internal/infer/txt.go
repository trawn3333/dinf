// Package infer turns public signals into labeled guesses.
package infer

import (
	"strings"

	"github.com/trawn3333/dinf/internal/model"
	"github.com/trawn3333/dinf/internal/textutil"
)

type txtRule struct {
	Prefix  string
	Service string
}

// txtRules match the start of a TXT record, case-insensitively.
var txtRules = []txtRule{
	{"google-site-verification=", "Google Search Console"},
	{"google-gws-recovery-domain-verification=", "Google Workspace"},
	{"ms=", "Microsoft 365"},
	{"facebook-domain-verification=", "Meta (Facebook)"},
	{"stripe-verification=", "Stripe"},
	{"atlassian-domain-verification=", "Atlassian"},
	{"atlassian-sending-domain-verification=", "Atlassian"},
	{"amazonses:", "Amazon SES"},
	{"apple-domain-verification=", "Apple"},
	{"docker-verification=", "Docker"},
	{"docusign=", "DocuSign"},
	{"dropbox-domain-verification=", "Dropbox"},
	{"h1-domain-verification=", "HackerOne"},
	{"have-i-been-pwned-verification=", "Have I Been Pwned"},
	{"hubspot-developer-verification=", "HubSpot"},
	{"logmein-domain-verification=", "LogMeIn"},
	{"logmein-verification=", "LogMeIn"},
	{"miro-verification=", "Miro"},
	{"notion-domain-verification=", "Notion"},
	{"slack-domain-verification=", "Slack"},
	{"status-page-domain-verification=", "Statuspage"},
	{"statuspage-domain-verification=", "Statuspage"},
	{"zoom-domain-verification=", "Zoom"},
	{"webexdomainverification.", "Webex"},
	{"webex-domain-verification=", "Webex"},
	{"adobe-idp-site-verification=", "Adobe"},
	{"canva-site-verification=", "Canva"},
	{"onetrust-domain-verification=", "OneTrust"},
	{"globalsign-domain-verification=", "GlobalSign"},
	{"teamviewer-sso-verification=", "TeamViewer"},
	{"yandex-verification=", "Yandex"},
	{"loaderio=", "Loader.io"},
	{"detectify-verification=", "Detectify"},
	{"protonmail-verification=", "Proton"},
	{"brave-ledger-verification=", "Brave"},
	{"cisco-ci-domain-verification=", "Cisco"},
	{"postman-domain-verification=", "Postman"},
	{"linear-domain-verification=", "Linear"},
	{"cursor-domain-verification=", "Cursor"},
	{"openai-domain-verification=", "OpenAI"},
	{"anthropic-domain-verification=", "Anthropic"},
	{"figma-domain-verification=", "Figma"},
	{"asana-domain-verification=", "Asana"},
	{"twilio-domain-verification=", "Twilio"},
	{"brevo-code:", "Brevo"},
	{"mandrill_verify.", "Mailchimp Transactional"},
	{"pardot", "Pardot"},
	{"wix-verification=", "Wix"},
	{"webflow-verification=", "Webflow"},
	{"bugcrowd-verification=", "Bugcrowd"},
	{"_github-pages-challenge-", "GitHub Pages"},
}

// Services finds third-party verification records in apex TXT strings.
func Services(txts []string) []model.Service {
	var out []model.Service
	seen := map[string]struct{}{}
	for _, raw := range txts {
		line := strings.TrimSpace(raw)
		low := strings.ToLower(line)
		if strings.HasPrefix(low, "v=spf1") || strings.HasPrefix(low, "v=dmarc1") {
			continue
		}
		for _, rule := range txtRules {
			if !strings.HasPrefix(low, rule.Prefix) {
				continue
			}
			key := rule.Service + "\n" + low
			if _, ok := seen[key]; ok {
				break
			}
			seen[key] = struct{}{}
			rec, _ := textutil.Clip(line, 180)
			out = append(out, model.Service{
				Name:     rule.Service,
				Evidence: "TXT " + rule.Prefix,
				Record:   rec,
			})
			break
		}
	}
	if out == nil {
		return []model.Service{}
	}
	return out
}
