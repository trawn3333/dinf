package mail

import "testing"

func TestMailProvider(t *testing.T) {
	cases := []struct {
		mx     []string
		spf    []string
		nullMX bool
		name   string
		conf   string
	}{
		{mx: []string{"aspmx.l.google.com", "alt1.aspmx.l.google.com"}, name: "Google Workspace", conf: "high"},
		{mx: []string{"example-com.mail.protection.outlook.com"}, name: "Microsoft 365", conf: "high"},
		{mx: []string{"mail.protonmail.ch"}, name: "Proton Mail", conf: "high"},
		{mx: []string{"mx1.titan.email"}, name: "Titan Email", conf: "high"},
		{nullMX: true, name: "none", conf: "high"},
		{name: "none", conf: "high"},
		{spf: []string{"_spf.google.com"}, name: "Google Workspace", conf: "low"},
		{mx: []string{"smtp1-dca.wordpress.org"}, name: "Automattic", conf: "high"},
		{mx: []string{"mail.example.net"}, name: "unknown", conf: "low"},
	}
	for _, tc := range cases {
		got := MailProvider(tc.mx, tc.spf, tc.nullMX)
		if got.Name != tc.name || got.Confidence != tc.conf {
			t.Errorf("MailProvider(%v, %v, %v) = %s/%s, want %s/%s", tc.mx, tc.spf, tc.nullMX, got.Name, got.Confidence, tc.name, tc.conf)
		}
	}
}
