// Package config parses dinf's command line.
package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"time"
)

// ErrHelp means the user asked for --help and usage was already written.
var ErrHelp = errors.New("help")

// FlagError is a flag-parse failure that was already written to the usage writer.
type FlagError struct{ Err error }

func (e FlagError) Error() string { return e.Err.Error() }
func (e FlagError) Unwrap() error { return e.Err }

// Config is a parsed invocation.
type Config struct {
	Domain       string
	JSON         bool
	Quick        bool
	NoSubdomains bool
	NoColor      bool
	RequireRoot  bool
	Timestamps   bool
	Timeout      time.Duration
	Concurrency  int
	Only         map[string]bool
	Resolvers    []string
	Version      string
	ShowVersion  bool
	ShowSchema   bool
}

// Echo sections, in stable order, when Only is set.
func (c Config) OnlyList() []string {
	if len(c.Only) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(c.Only))
	for k := range c.Only {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Show reports whether a section should appear in the output.
func (c Config) Show(section string) bool {
	if len(c.Only) == 0 {
		return true
	}
	return c.Only[section]
}

// Collect reports whether a section's probes should run.
// --only summary runs every probe and prints only the summary.
func (c Config) Collect(section string) bool {
	if len(c.Only) == 0 {
		return true
	}
	if len(c.Only) == 1 && c.Only["summary"] {
		return true
	}
	return c.Only[section]
}

// FullSummary is true when the summary is built from every section.
func (c Config) FullSummary() bool {
	if !c.Collect("summary") {
		return false
	}
	if len(c.Only) == 0 || (len(c.Only) == 1 && c.Only["summary"]) {
		return true
	}
	return false
}

var aliases = map[string]string{
	"dns":         "dns",
	"subdomain":   "subdomains",
	"subdomains":  "subdomains",
	"subs":        "subdomains",
	"ct":          "subdomains",
	"reach":       "reach",
	"hosts":       "reach",
	"ports":       "reach",
	"ip":          "reach",
	"ping":        "reach",
	"web":         "web",
	"http":        "web",
	"https":       "web",
	"tls":         "tls",
	"cert":        "tls",
	"certs":       "tls",
	"ssl":         "tls",
	"mail":        "mail",
	"email":       "mail",
	"mx":          "mail",
	"whois":       "whois",
	"rdap":        "whois",
	"summary":     "summary",
	"services":    "services",
	"thirdparty":  "services",
	"third-party": "services",
}

// Parse reads args. version is printed in the usage banner.
func Parse(args []string, version string, out io.Writer) (Config, error) {
	fs := flag.NewFlagSet("dinf", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.Usage = func() {
		fmt.Fprintf(out, usage, version)
		fs.PrintDefaults()
	}

	var (
		asJSON      bool
		quick       bool
		noSub       bool
		noColor     bool
		requireRoot bool
		privileged  bool
		timeout     time.Duration
		concurrency int
		only        string
		resolvers   string
		showVersion bool
		showSchema  bool
		timestamps  bool
	)
	fs.BoolVar(&asJSON, "json", false, "print the report as JSON instead of text")
	fs.BoolVar(&quick, "quick", false, "skip slower checks (subdomain wordlist, certificate transparency, extended ports, SMTP banner, MTA-STS fetch)")
	fs.BoolVar(&noSub, "no-subdomains", false, "do not discover subdomains (no wordlist, certificate transparency, or SAN expansion)")
	fs.BoolVar(&noColor, "no-color", false, "disable ANSI color (also disabled when stdout is not a terminal, or when NO_COLOR is set)")
	fs.DurationVar(&timeout, "timeout", 45*time.Second, "overall time budget, for example 30s or 2m (default 25s with --quick when this flag is omitted)")
	fs.IntVar(&concurrency, "concurrency", 20, "maximum concurrent probes (1-64)")
	fs.StringVar(&only, "only", "", "comma-separated sections to run: dns, subdomains, reach, web, tls, mail, whois, summary, services")
	fs.StringVar(&resolvers, "resolvers", "", "comma-separated DNS resolvers (host or host:port). Default: system resolvers, then 1.1.1.1, 8.8.8.8, and 9.9.9.9")
	fs.BoolVar(&requireRoot, "require-root", false, "exit immediately if a raw ICMP socket cannot be opened")
	fs.BoolVar(&privileged, "privileged", false, "alias of --require-root")
	fs.BoolVar(&showVersion, "version", false, "print the version and exit")
	fs.BoolVar(&showSchema, "schema", false, "print the JSON schema and exit")
	fs.BoolVar(&timestamps, "timestamps", false, "include queried_at and elapsed_ms in JSON (omitted by default so unchanged domains diff cleanly)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return Config{}, ErrHelp
		}
		return Config{}, FlagError{Err: err}
	}
	if showVersion {
		return Config{ShowVersion: true, Version: version}, nil
	}
	if showSchema {
		return Config{ShowSchema: true, Version: version}, nil
	}
	rest := fs.Args()
	if len(rest) != 1 {
		fs.Usage()
		if len(rest) == 0 {
			return Config{}, errors.New("usage: dinf [flags] <domain>")
		}
		return Config{}, errors.New("usage: dinf [flags] <domain>")
	}
	timeoutSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "timeout" {
			timeoutSet = true
		}
	})
	if quick && !timeoutSet {
		timeout = 25 * time.Second
	}
	if timeout <= 0 {
		return Config{}, errors.New("--timeout must be positive")
	}
	if concurrency < 1 || concurrency > 64 {
		return Config{}, errors.New("--concurrency must be between 1 and 64")
	}
	onlyMap, err := parseOnly(only)
	if err != nil {
		return Config{}, err
	}
	res, err := parseResolvers(resolvers)
	if err != nil {
		return Config{}, err
	}
	return Config{
		Domain:       rest[0],
		JSON:         asJSON,
		Quick:        quick,
		NoSubdomains: noSub,
		NoColor:      noColor,
		RequireRoot:  requireRoot || privileged,
		Timestamps:   timestamps,
		Timeout:      timeout,
		Concurrency:  concurrency,
		Only:         onlyMap,
		Resolvers:    res,
		Version:      version,
	}, nil
}

func parseOnly(s string) (map[string]bool, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	out := map[string]bool{}
	for _, part := range strings.Split(s, ",") {
		part = strings.ToLower(strings.TrimSpace(part))
		if part == "" {
			continue
		}
		canon, ok := aliases[part]
		if !ok {
			return nil, fmt.Errorf("unknown section %q (want dns, subdomains, reach, web, tls, mail, whois, summary, services)", part)
		}
		out[canon] = true
	}
	if len(out) == 0 {
		return nil, errors.New("--only did not name a section")
	}
	return out, nil
}

func parseResolvers(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	var out []string
	seen := map[string]struct{}{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		hp, err := resolverAddr(part)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[hp]; ok {
			continue
		}
		seen[hp] = struct{}{}
		out = append(out, hp)
	}
	if len(out) == 0 {
		return nil, errors.New("--resolvers did not name a server")
	}
	return out, nil
}

func resolverAddr(s string) (string, error) {
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s, nil
	}
	if ip := net.ParseIP(s); ip != nil {
		return net.JoinHostPort(s, "53"), nil
	}
	if strings.Contains(s, " ") {
		return "", fmt.Errorf("invalid resolver %q", s)
	}
	return net.JoinHostPort(s, "53"), nil
}

const usage = `dinf %s — how a domain is configured, what it runs, and what it is for

Usage:
  dinf [flags] <domain>

Examples:
  dinf example.com
  dinf --json github.com
  dinf --quick --only dns,mail example.com
  dinf --timeout 20s --concurrency 8 example.com
  sudo dinf example.com

dinf is light-touch. It queries public DNS, fetches a few well-known URLs,
opens a single TCP connection to common ports, and tries one AXFR per
nameserver (reported as allowed or refused; the zone is not dumped).
It does not log in, exploit anything, or send SYN probes.

Privileges:
  DNS, HTTP, TLS, WHOIS, and TCP connect checks need no special privileges.
  Two checks need a raw ICMP socket: ICMP echo (ping), and TTL-based OS
  guesses. They run only when this process can open one.
  On Linux that is root, or CAP_NET_RAW:
      sudo setcap cap_net_raw+ep <path-to-dinf>
  On Linux, ping alone may also work without root when
  /proc/sys/net/ipv4/ping_group_range allows unprivileged ICMP. TTL is
  visible only on a raw socket. Without permission those checks are skipped
  and called out in the report. --require-root (alias --privileged) exits
  immediately when a raw socket cannot be opened. On macOS, use sudo;
  setcap is Linux-only.

Optional API keys (never required, never printed):
  SECURITYTRAILS_API_KEY   extra passive subdomain names
  SHODAN_API_KEY           hosting and OS hints for a few resolved addresses

Exit status:
  0  a report was written (individual check failures are inside the report)
  2  bad usage, invalid domain, or --require-root failed

Sections for --only:
  dns, subdomains, reach, web, tls, mail, whois, summary, services
  --only summary runs the full assessment and prints only the summary.

Flags:
`
