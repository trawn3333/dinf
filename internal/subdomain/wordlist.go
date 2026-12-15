package subdomain

// Wordlist is a small set of common labels. It is not a brute-force dictionary.
func Wordlist() []string {
	return []string{
		"www", "www1", "www2", "mail", "smtp", "imap", "pop", "pop3", "webmail",
		"autodiscover", "autoconfig", "lyncdiscover", "sip", "owa", "exchange",
		"ns1", "ns2", "ns3", "dns", "dns1", "dns2",
		"api", "api1", "api2", "app", "apps", "dev", "development",
		"staging", "stage", "test", "testing", "qa", "uat", "beta", "demo",
		"sandbox", "preview", "admin", "portal", "vpn", "remote", "gateway",
		"git", "gitlab", "jenkins", "ci", "build", "blog", "shop", "store",
		"cdn", "static", "assets", "media", "images", "img", "m", "mobile",
		"ftp", "sftp", "status", "monitor", "metrics", "login", "auth", "sso",
		"id", "accounts", "account", "support", "help", "docs", "wiki",
		"intranet", "internal", "old", "new", "backup", "email", "newsletter",
		"calendar", "cpanel", "whm", "panel", "origin", "secure", "billing",
		"files", "download", "downloads", "cloud", "lab", "dashboard",
		"graphql", "ws", "hooks", "webhook", "oauth", "forum", "community",
		"search", "proxy", "link", "go", "track", "analytics", "jobs", "careers",
		"news", "kb", "jira", "confluence", "grafana", "kibana", "sentry",
		"prometheus", "registry", "packages", "staging-api", "dev-api",
	}
}
