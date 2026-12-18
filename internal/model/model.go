// Package model is the stable JSON document dinf prints with --json.
// schema_version 1.1.0. Field names are part of the contract described in
// schema/dinf.schema.json.
package model

import "time"

const SchemaVersion = "1.1.0"

const (
	// StatusOK means the lookup succeeded and returned data.
	StatusOK = "ok"
	// StatusEmpty means the lookup succeeded and the record is not present.
	StatusEmpty = "empty"
	// StatusFailed means the lookup did not succeed. An empty list next to this
	// status is not evidence that the record is absent.
	StatusFailed = "failed"
)

// Report is the full assessment. A null section was not run. An empty
// array or object means the section ran and found nothing.
type Report struct {
	SchemaVersion string       `json:"schema_version"`
	Tool          Tool         `json:"tool"`
	Domain        string       `json:"domain"`
	QueriedAt     string       `json:"queried_at,omitempty"`
	ElapsedMS     int64        `json:"elapsed_ms,omitempty"`
	Options       RunOptions   `json:"options"`
	Privileges    Privileges   `json:"privileges"`
	Warnings      []Warning    `json:"warnings"`
	Errors        []CheckError `json:"errors"`
	Skipped       []Skipped    `json:"skipped"`
	DNS           *DNS         `json:"dns"`
	Subdomains    *Subdomains  `json:"subdomains"`
	Hosts         []Host       `json:"hosts"`
	Web           []Web        `json:"web"`
	TLS           []TLS        `json:"tls"`
	OSHints       []OSHint     `json:"os_hints"`
	Mail          *Mail        `json:"mail"`
	ThirdParty    []Service    `json:"third_party"`
	RDAP          *RDAP        `json:"rdap"`
	Summary       *Summary     `json:"summary"`
}

// Tool identifies the binary that produced the report.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// RunOptions echoes the flags that shaped this run.
type RunOptions struct {
	Quick        bool     `json:"quick"`
	Timeout      string   `json:"timeout"`
	Concurrency  int      `json:"concurrency"`
	Only         []string `json:"only"`
	NoSubdomains bool     `json:"no_subdomains"`
	RequireRoot  bool     `json:"require_root"`
	Timestamps   bool     `json:"timestamps"`
	Resolvers    []string `json:"resolvers"`
}

// CheckStatus distinguishes a failed lookup from a verified absence.
type CheckStatus struct {
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

// Privileges records whether raw ICMP was available.
type Privileges struct {
	UID           int    `json:"uid"`
	EUID          int    `json:"euid"`
	Root          bool   `json:"root"`
	CAPNetRaw     bool   `json:"cap_net_raw"`
	ICMPMode      string `json:"icmp_mode"`
	TTLObservable bool   `json:"ttl_observable"`
}

// Warning is a human-readable limitation, including missing privileges.
type Warning struct {
	Code    string `json:"code"`
	Check   string `json:"check"`
	Message string `json:"message"`
}

// CheckError is a failed probe. The rest of the report is still usable.
type CheckError struct {
	Check   string `json:"check"`
	Message string `json:"message"`
}

// Skipped records a check that was not attempted, and why.
type Skipped struct {
	Check  string `json:"check"`
	Reason string `json:"reason"`
}

// Inference is a labeled guess. Confidence is high, medium, or low.
type Inference struct {
	Name       string `json:"name"`
	Confidence string `json:"confidence"`
	Evidence   string `json:"evidence"`
}

// DNS is the DNS section.
type DNS struct {
	Resolver string    `json:"resolver"`
	Records  Records   `json:"records"`
	DNSSEC   DNSSEC    `json:"dnssec"`
	Provider Inference `json:"provider"`
	AXFR     AXFR      `json:"axfr"`
}

// Records holds the resource records that were queried.
type Records struct {
	A      []string     `json:"a"`
	AAAA   []string     `json:"aaaa"`
	CNAME  []string     `json:"cname"`
	NS     []NS         `json:"ns"`
	SOA    *SOA         `json:"soa"`
	MX     []MX         `json:"mx"`
	TXT    []string     `json:"txt"`
	CAA    []CAA        `json:"caa"`
	SRV    []SRV        `json:"srv"`
	HTTPS  []HTTPSRR    `json:"https"`
	Status RecordStatus `json:"status"`
}

// RecordStatus is one entry per record type. status is ok, empty, or failed.
type RecordStatus struct {
	A     CheckStatus `json:"a"`
	AAAA  CheckStatus `json:"aaaa"`
	CNAME CheckStatus `json:"cname"`
	NS    CheckStatus `json:"ns"`
	SOA   CheckStatus `json:"soa"`
	MX    CheckStatus `json:"mx"`
	TXT   CheckStatus `json:"txt"`
	CAA   CheckStatus `json:"caa"`
	SRV   CheckStatus `json:"srv"`
	HTTPS CheckStatus `json:"https"`
}

// NS is a nameserver and any glue addresses.
type NS struct {
	Host string   `json:"host"`
	IPs  []string `json:"ips"`
}

// SOA is the start of authority.
type SOA struct {
	NS      string `json:"ns"`
	Email   string `json:"email"`
	Serial  uint32 `json:"serial"`
	Refresh uint32 `json:"refresh"`
	Retry   uint32 `json:"retry"`
	Expire  uint32 `json:"expire"`
	Minimum uint32 `json:"minimum"`
}

// MX is a mail exchanger. Null is true for an RFC 7505 null MX.
type MX struct {
	Preference int      `json:"preference"`
	Host       string   `json:"host"`
	IPs        []string `json:"ips"`
	Null       bool     `json:"null"`
}

// CAA is a certification authority authorization record.
type CAA struct {
	Flag  uint8  `json:"flag"`
	Tag   string `json:"tag"`
	Value string `json:"value"`
}

// SRV is a service location record that was present.
type SRV struct {
	Service  string `json:"service"`
	Priority int    `json:"priority"`
	Weight   int    `json:"weight"`
	Port     int    `json:"port"`
	Target   string `json:"target"`
}

// HTTPSRR is an HTTPS/SVCB record.
type HTTPSRR struct {
	Priority int    `json:"priority"`
	Target   string `json:"target"`
	Params   string `json:"params"`
}

// DNSSEC reports whether the zone appears signed.
type DNSSEC struct {
	Signed       bool   `json:"signed"`
	DS           bool   `json:"ds"`
	DNSKEY       bool   `json:"dnskey"`
	RRSIG        bool   `json:"rrsig"`
	Validated    bool   `json:"validated"`
	DSStatus     string `json:"ds_status"`
	DNSKEYStatus string `json:"dnskey_status"`
	Error        string `json:"error,omitempty"`
}

// AXFR is the zone-transfer attempt. Status is allowed, refused, mixed, or unavailable.
type AXFR struct {
	Status      string   `json:"status"`
	Nameservers []AXFRNS `json:"nameservers"`
}

// AXFRNS is the result against one authoritative server.
type AXFRNS struct {
	Nameserver  string `json:"nameserver"`
	Address     string `json:"address"`
	Status      string `json:"status"`
	RecordCount int    `json:"record_count"`
	Truncated   bool   `json:"truncated"`
	Error       string `json:"error,omitempty"`
}

// Subdomains is passive and light active name discovery.
type Subdomains struct {
	Checked                 int         `json:"checked"`
	Wildcard                bool        `json:"wildcard"`
	WildcardIPs             []string    `json:"wildcard_ips"`
	WildcardCertificate     bool        `json:"wildcard_certificate"`
	WildcardSuppressed      int         `json:"wildcard_suppressed"`
	CertificateTransparency CTResult    `json:"certificate_transparency"`
	Names                   []Subdomain `json:"names"`
}

// CTResult describes the certificate-transparency source that was used.
type CTResult struct {
	Source    string `json:"source"`
	NamesSeen int    `json:"names_seen,omitempty"`
	Retrieval string `json:"retrieval"`
	Error     string `json:"error,omitempty"`
}

// Subdomain is one discovered name.
type Subdomain struct {
	Name          string   `json:"name"`
	Sources       []string `json:"sources"`
	Resolved      bool     `json:"resolved"`
	WildcardMatch bool     `json:"wildcard_match"`
	IPs           []string `json:"ips"`
	CNAME         string   `json:"cname"`
	Status        string   `json:"status"`
	Error         string   `json:"error,omitempty"`
}

// Host is reachability and ownership for one hostname.
type Host struct {
	Name  string `json:"name"`
	Role  string `json:"role"`
	IPs   []IP   `json:"ips"`
	Ports []Port `json:"ports"`
	Ping  *Ping  `json:"ping,omitempty"`
}

// IP is one address and whatever ownership data came back.
type IP struct {
	Address      string `json:"address"`
	PTR          string `json:"ptr"`
	ASN          int    `json:"asn,omitempty"`
	Prefix       string `json:"prefix"`
	ASName       string `json:"as_name"`
	Country      string `json:"country"`
	Registry     string `json:"registry"`
	Network      string `json:"network"`
	NetworkRole  string `json:"network_role"`
	Private      bool   `json:"private"`
	LookupStatus string `json:"lookup_status"`
	LookupError  string `json:"lookup_error,omitempty"`
}

// Port is one TCP connect check. State is open, closed, or filtered.
type Port struct {
	Port      int    `json:"port"`
	Open      bool   `json:"open"`
	State     string `json:"state"`
	LatencyMS int64  `json:"latency_ms,omitempty"`
}

// Ping is a single ICMP echo. Method is raw or unprivileged.
type Ping struct {
	Reachable bool   `json:"reachable"`
	RTTMS     int64  `json:"rtt_ms,omitempty"`
	TTL       int    `json:"ttl,omitempty"`
	Method    string `json:"method"`
	Error     string `json:"error,omitempty"`
}

// Web is one HTTP probe.
type Web struct {
	Host            string               `json:"host"`
	URL             string               `json:"url"`
	FinalURL        string               `json:"final_url"`
	Status          int                  `json:"status"`
	Redirects       []Redirect           `json:"redirects"`
	Downgraded      bool                 `json:"downgraded"`
	Title           string               `json:"title"`
	Excerpt         string               `json:"excerpt"`
	Server          string               `json:"server"`
	PoweredBy       string               `json:"powered_by"`
	Via             string               `json:"via"`
	Headers         map[string]string    `json:"headers"`
	SecurityHeaders map[string]SecHeader `json:"security_headers"`
	Cookies         []Cookie             `json:"cookies"`
	Robots          *Doc                 `json:"robots_txt,omitempty"`
	Sitemap         *Doc                 `json:"sitemap,omitempty"`
	SecurityTxt     *Doc                 `json:"security_txt,omitempty"`
	Technologies    []Technology         `json:"technologies"`
	Retrieval       string               `json:"retrieval"`
	Error           string               `json:"error,omitempty"`
}

// Redirect is one hop.
type Redirect struct {
	Status   int    `json:"status"`
	URL      string `json:"url"`
	Location string `json:"location"`
}

// SecHeader is a security header, present or not.
type SecHeader struct {
	Present   bool   `json:"present"`
	Value     string `json:"value,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

// Cookie records flags only. Values are never stored.
type Cookie struct {
	Name     string `json:"name"`
	Secure   bool   `json:"secure"`
	HTTPOnly bool   `json:"http_only"`
	SameSite string `json:"same_site"`
}

// Doc is robots.txt, a sitemap, or security.txt.
type Doc struct {
	URL       string `json:"url"`
	Status    int    `json:"status"`
	Present   bool   `json:"present"`
	Bytes     int    `json:"bytes"`
	Locations int    `json:"locations,omitempty"`
	Excerpt   string `json:"excerpt"`
	Retrieval string `json:"retrieval"`
	Error     string `json:"error,omitempty"`
}

// Technology is one fingerprint match.
type Technology struct {
	Name       string `json:"name"`
	Category   string `json:"category"`
	Confidence string `json:"confidence"`
	Evidence   string `json:"evidence"`
}

// TLS is a certificate and the negotiated parameters.
type TLS struct {
	Host        string   `json:"host"`
	Port        int      `json:"port"`
	Protocol    string   `json:"protocol"`
	Cipher      string   `json:"cipher"`
	Issuer      string   `json:"issuer"`
	Subject     string   `json:"subject"`
	NotBefore   string   `json:"not_before"`
	NotAfter    string   `json:"not_after"`
	SANs        []string `json:"sans"`
	SelfSigned  bool     `json:"self_signed"`
	VerifyError string   `json:"verify_error,omitempty"`
	Error       string   `json:"error,omitempty"`
}

// OSHint is explicitly a guess.
type OSHint struct {
	Host       string `json:"host"`
	Guess      string `json:"guess"`
	Confidence string `json:"confidence"`
	Source     string `json:"source"`
	Evidence   string `json:"evidence"`
}

// Mail is the mail section.
type Mail struct {
	NullMX   bool      `json:"null_mx"`
	MX       []MX      `json:"mx"`
	Provider Inference `json:"provider"`
	SPF      SPF       `json:"spf"`
	DMARC    DMARC     `json:"dmarc"`
	DKIM     DKIM      `json:"dkim"`
	MTASTS   MTASTS    `json:"mta_sts"`
	TLSRPT   TLSRPT    `json:"tls_rpt"`
	BIMI     BIMI      `json:"bimi"`
	SMTP     []SMTP    `json:"smtp"`
}

// Mechanism is one SPF mechanism or modifier.
type Mechanism struct {
	Qualifier string `json:"qualifier"`
	Type      string `json:"type"`
	Value     string `json:"value"`
}

// Include is one SPF include looked up one level deep.
type Include struct {
	Domain string `json:"domain"`
	Record string `json:"record"`
	Error  string `json:"error,omitempty"`
}

// SPF is a parsed SPF record. Records holds every v=spf1 TXT.
type SPF struct {
	Present        bool        `json:"present"`
	Records        []string    `json:"records"`
	Valid          bool        `json:"valid"`
	Mechanisms     []Mechanism `json:"mechanisms"`
	Includes       []string    `json:"includes"`
	IncludeRecords []Include   `json:"include_records"`
	Redirect       string      `json:"redirect"`
	HasAll         bool        `json:"has_all"`
	All            string      `json:"all"`
	DNSLookups     int         `json:"dns_lookups"`
	Warnings       []string    `json:"warnings"`
	Retrieval      string      `json:"retrieval"`
	Error          string      `json:"error,omitempty"`
}

// DMARC is a parsed DMARC record.
type DMARC struct {
	Present   bool     `json:"present"`
	Record    string   `json:"record"`
	Valid     bool     `json:"valid"`
	Policy    string   `json:"policy"`
	SubPolicy string   `json:"sub_policy"`
	Pct       *int     `json:"pct,omitempty"`
	RUA       []string `json:"rua"`
	RUF       []string `json:"ruf"`
	ADKIM     string   `json:"adkim"`
	ASPF      string   `json:"aspf"`
	Warnings  []string `json:"warnings"`
	Retrieval string   `json:"retrieval"`
	Error     string   `json:"error,omitempty"`
}

// DKIM is the common-selector probe. Absence is not proof a custom selector is unused.
// Empty counts selectors that returned a revoked key (v=DKIM1 with an empty p=).
type DKIM struct {
	Checked []string  `json:"checked"`
	Records []DKIMRec `json:"records"`
	Empty   int       `json:"empty"`
}

// DKIMRec is one selector that published a key or a CNAME.
type DKIMRec struct {
	Selector string `json:"selector"`
	Record   string `json:"record"`
	Status   string `json:"status"`
	Error    string `json:"error,omitempty"`
}

// MTASTS is the MTA-STS TXT and, when fetched, the policy.
type MTASTS struct {
	Present   bool     `json:"present"`
	TXT       string   `json:"txt"`
	ID        string   `json:"id"`
	Mode      string   `json:"mode"`
	MX        []string `json:"mx"`
	MaxAge    int      `json:"max_age"`
	Policy    string   `json:"policy"`
	Retrieval string   `json:"retrieval"`
	Error     string   `json:"error,omitempty"`
}

// TLSRPT is the TLS reporting record.
type TLSRPT struct {
	Present   bool     `json:"present"`
	Record    string   `json:"record"`
	RUA       []string `json:"rua"`
	Retrieval string   `json:"retrieval"`
	Error     string   `json:"error,omitempty"`
}

// BIMI is the default BIMI record.
type BIMI struct {
	Present   bool   `json:"present"`
	Record    string `json:"record"`
	Location  string `json:"location"`
	Authority string `json:"authority"`
	Retrieval string `json:"retrieval"`
	Error     string `json:"error,omitempty"`
}

// SMTP is a banner and STARTTLS check on port 25.
type SMTP struct {
	Host              string   `json:"host"`
	Port              int      `json:"port"`
	Banner            string   `json:"banner"`
	Software          string   `json:"software"`
	EHLO              []string `json:"ehlo"`
	STARTTLS          bool     `json:"starttls"`
	TLSProtocol       string   `json:"tls_protocol"`
	TLSCipher         string   `json:"tls_cipher"`
	CertificateIssuer string   `json:"certificate_issuer"`
	Error             string   `json:"error,omitempty"`
}

// Service is a third party inferred from a TXT verification record.
type Service struct {
	Name     string `json:"name"`
	Evidence string `json:"evidence"`
	Record   string `json:"record"`
}

// RDAP is registration data from RDAP, or WHOIS when RDAP is unavailable.
type RDAP struct {
	Source      string   `json:"source"`
	Registrar   string   `json:"registrar"`
	Status      []string `json:"status"`
	Created     string   `json:"created"`
	Updated     string   `json:"updated"`
	Expires     string   `json:"expires"`
	Nameservers []string `json:"nameservers"`
	Retrieval   string   `json:"retrieval"`
	Error       string   `json:"error,omitempty"`
}

// Summary is the plain-English picture and the notable findings.
type Summary struct {
	Purpose   string    `json:"purpose"`
	Narrative string    `json:"narrative"`
	Hosting   []string  `json:"hosting"`
	Stack     []string  `json:"stack"`
	Findings  []Finding `json:"findings"`
}

// Finding is one notable configuration note.
// Severity is info, low, medium, or high.
type Finding struct {
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
}

// New returns a report with empty slices so JSON arrays are [] rather than null.
func New(domain, version string, now time.Time) *Report {
	return &Report{
		SchemaVersion: SchemaVersion,
		Tool:          Tool{Name: "dinf", Version: version},
		Domain:        domain,
		QueriedAt:     now.UTC().Format(time.RFC3339),
		Warnings:      []Warning{},
		Errors:        []CheckError{},
		Skipped:       []Skipped{},
		Options: RunOptions{
			Only:      []string{},
			Resolvers: []string{},
		},
	}
}

// EmptyRecords returns record slices that marshal as arrays.
func EmptyRecords() Records {
	return Records{
		A: []string{}, AAAA: []string{}, CNAME: []string{},
		NS: []NS{}, MX: []MX{}, TXT: []string{}, CAA: []CAA{},
		SRV: []SRV{}, HTTPS: []HTTPSRR{},
	}
}

// SecurityHeaderNames is the fixed set reported for every web probe.
func SecurityHeaderNames() []string {
	return []string{
		"strict-transport-security",
		"content-security-policy",
		"content-security-policy-report-only",
		"x-frame-options",
		"x-content-type-options",
		"referrer-policy",
		"permissions-policy",
		"cross-origin-opener-policy",
		"cross-origin-resource-policy",
		"cross-origin-embedder-policy",
		"x-xss-protection",
	}
}

// BlankSecurityHeaders returns every tracked header as absent.
func BlankSecurityHeaders() map[string]SecHeader {
	out := make(map[string]SecHeader, 11)
	for _, n := range SecurityHeaderNames() {
		out[n] = SecHeader{}
	}
	return out
}
