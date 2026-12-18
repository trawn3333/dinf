# dinf

`dinf` is a single-static-binary Unix tool that takes a domain name and reports how it is configured, what it appears to run, and what it is for. It uses DNS, certificate transparency, a short built-in hostname list, HTTP, TLS, and RDAP/WHOIS. No API key and no root access are required.

It is light-touch. It opens one TCP connection per common port, fetches a few well-known URLs, and tries one AXFR per nameserver. AXFR is reported as allowed or refused; the zone is not saved. It does not log in, exploit services, or send SYN probes.

## Install

Go 1.22 or newer. The module path is `github.com/trawn3333/dinf`, and the command lives at the module root, so this installs a `dinf` binary:

```
go install github.com/trawn3333/dinf@latest
```

From a clone:

```
git clone https://github.com/trawn3333/dinf.git
cd dinf
make build
./bin/dinf example.com
```

`make build-all` cross-compiles static binaries for linux/amd64, linux/arm64, darwin/amd64, and darwin/arm64. `.goreleaser.yaml` builds those four binaries and `.deb` packages for the Linux architectures. A tagged `v*` push runs GoReleaser and publishes a GitHub Release.

### .deb from a GitHub Release

After a release exists (this repo is not tagged yet):

```
curl -fsSL -o dinf_amd64.deb https://github.com/trawn3333/dinf/releases/download/v0.1.0/dinf_0.1.0_amd64.deb
sudo apt install ./dinf_amd64.deb
```

The package installs `/usr/bin/dinf` and `man dinf`.

### apt on Pop!_OS or Ubuntu

Releases also publish a signed apt repository on the `gh-pages` branch, served at `https://trawn3333.github.io/dinf/` once GitHub Pages is enabled for that branch. The signing key is not in git. The release workflow writes `dinf-archive-keyring.gpg` and `dinf-archive-keyring.asc` onto `gh-pages` from the `APT_GPG_PRIVATE_KEY` secret.

```
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL -o /etc/apt/keyrings/dinf-archive-keyring.gpg https://trawn3333.github.io/dinf/dinf-archive-keyring.gpg
echo "deb [signed-by=/etc/apt/keyrings/dinf-archive-keyring.gpg] https://trawn3333.github.io/dinf stable main" | sudo tee /etc/apt/sources.list.d/dinf.list
sudo apt update
sudo apt install dinf
```

Create the signing key locally, commit nothing private, and store only the secret in GitHub:

```
gpg --full-generate-key
gpg --armor --export-secret-keys KEYID    # paste into secret APT_GPG_PRIVATE_KEY
gpg --armor --export KEYID                # public half; the workflow publishes this
```

If the key has a passphrase, also set `APT_GPG_PASSPHRASE`. Leave that secret unset when the key has no passphrase.

## Privileges

DNS, HTTP, TLS, WHOIS, and TCP connect checks need nothing special.

ICMP echo (ping) and TTL-based OS guesses need a raw ICMP socket:

- root (`sudo dinf example.com`), or
- on Linux, `CAP_NET_RAW`: `sudo setcap cap_net_raw+ep $(command -v dinf)`

On Linux, ping alone can also work without root when `/proc/sys/net/ipv4/ping_group_range` allows unprivileged ICMP. TTL is visible only on a raw socket. Without permission those checks are skipped, and the report says so. `--require-root` (alias `--privileged`) exits immediately when a raw socket cannot be opened. macOS has no `setcap`; use `sudo`. dinf does not send SYN probes.

## Usage

```
dinf [flags] <domain>
```

```
dinf example.com
dinf --json github.com
dinf --quick --only dns,mail example.com
dinf --timeout 20s --concurrency 8 example.com
dinf --schema
```

| Flag | Meaning |
| --- | --- |
| `--json` | JSON instead of the terminal report |
| `--quick` | Skip the wordlist, certificate transparency, extended ports, SMTP banner, and MTA-STS fetch |
| `--no-subdomains` | Do not discover subdomains |
| `--timeout` | Overall budget (default 45s, or 25s with `--quick`) |
| `--concurrency` | Parallel probes, 1–64 (default 20) |
| `--only` | `dns,subdomains,reach,web,tls,mail,whois,summary,services` |
| `--resolvers` | DNS servers, `host` or `host:port` |
| `--no-color` | No ANSI color (`NO_COLOR` and non-terminals do this too) |
| `--require-root`, `--privileged` | Fail if raw ICMP is unavailable |
| `--version`, `--schema`, `--help` | Version, JSON Schema, usage |

Exit status is 0 when a report was written. Check failures are inside the report. Exit status is 2 for bad usage, an invalid domain, or `--require-root`.

Optional environment variables, never required and never printed: `SECURITYTRAILS_API_KEY`, `SHODAN_API_KEY`.

## What it collects

- DNS: A, AAAA, CNAME, NS, SOA, MX, TXT, CAA, SRV, HTTPS, DNSSEC, nameserver provider, one AXFR attempt per nameserver
- Subdomains: crt.sh, then Cert Spotter if crt.sh fails, plus a small built-in wordlist, plus certificate SANs. Wildcard DNS answers are not treated as real hosts
- Reachability: TCP connect on common ports, latency, ICMP ping when the process is allowed to send it
- Address ownership: PTR, Team Cymru ASN/country, CDN or host guess
- Web: redirects, status, title, server headers, security headers, cookie flags (never cookie values), robots.txt, sitemap, security.txt, a built-in fingerprint list
- TLS: issuer, dates, SANs, negotiated protocol and cipher, verification
- OS guesses, labeled with confidence, from SSH banners, Server headers that name an OS, and raw-socket TTL
- Mail: MX provider, SPF, DMARC, DKIM at common selectors, MTA-STS, TLS-RPT, BIMI, SMTP banner and STARTTLS
- TXT verification records (Google, Microsoft, Atlassian, Stripe, and others)
- RDAP, with WHOIS port 43 as a fallback
- A plain-English summary and a list of notable findings

## JSON

`dinf --json` prints one document. `dinf --schema` prints the schema, which is also `schema/dinf.schema.json`. `schema_version` is `1.1.0`. A null section was not run. An empty array with status `empty` means the lookup succeeded and the record is absent. Status `failed` means the lookup did not succeed after retries, so the record was not verified absent. Finding severity is `info`, `low`, `medium`, or `high`. `privileges.icmp_mode` is `raw`, `unprivileged`, or `unavailable`.

Transient timeouts, connection resets, DNS SERVFAIL, and HTTP 429/5xx are retried twice with a short backoff. A refused connection is left as a result.

`latency_ms`, `rtt_ms`, and `elapsed_ms` are rounded to the nearest 50 milliseconds. Record TTLs are not stored, because they count down on every recursive query. Default JSON omits `queried_at` and `elapsed_ms`. Pass `--timestamps` to include them. Lists are sorted, and per-request header identifiers such as `cf-ray` are omitted. `diff -u <(dinf --json example.com) <(dinf --json example.com)` should be empty when the domain and the network path are unchanged. Anycast addresses, a zone that publishes two different SOAs, and which names a certificate-transparency response includes can still change between runs. Those are different answers from the network, not timer noise.

## Sample: example.com

```
dinf 0.1.0  example.com
2026-12-15 02:25:28 UTC   17.8s   schema 1.1.0

Warnings
  ICMP ping and TTL-based OS hints were skipped because this process cannot open a raw
  ICMP socket, and unprivileged ICMP is not permitted. Re-run with sudo, or grant
  CAP_NET_RAW: sudo setcap cap_net_raw+ep <path-to-dinf>. TCP connect checks do not
  need extra privileges. dinf does not send SYN probes.
Skipped: icmp_ping, ttl_os_hint

Summary
  example.com looks like a placeholder page. DNS is hosted by Cloudflare. The site
  responds as "Example Domain". Mail is explicitly disabled with a null MX. No
  high-severity configuration issues stood out.
  Role            placeholder
  Hosting         DNS: Cloudflare; cdn: Cloudflare
  Stack           Cloudflare
  Findings
    low     HSTS is not set
      The HTTPS response has no Strict-Transport-Security header.
    low     No clickjacking control
      Neither X-Frame-Options nor a CSP frame-ancestors directive was set.
    low     X-Content-Type-Options is not set
      The response does not send nosniff.
    info    No Content-Security-Policy
      The homepage response did not include a Content-Security-Policy header.

DNS
  Resolver        1.1.1.1:53
  Provider        Cloudflare (high)
  DNSSEC          signed (DS, DNSKEY, RRSIG, validated)
  AXFR            refused
                  hera.ns.cloudflare.com 108.162.192.162  refused — read tcp 172.30.0.2:41948->108.162.192.162:53: read: connection reset by peer
                  elliott.ns.cloudflare.com 108.162.195.228  refused — read tcp 172.30.0.2:59570->108.162.195.228:53: read: connection reset by peer
  A               172.66.147.243
                  104.20.23.154
  AAAA            2606:4700:10::6814:179a
                  2606:4700:10::ac42:93f3
  NS              hera.ns.cloudflare.com  108.162.192.162, 172.64.32.162, 173.245.58.162, 2606:4700:50::adf5:3aa2, 2803:f800:50::6ca2:c0a2, 2a06:98c1:50::ac40:20a2
                  elliott.ns.cloudflare.com  108.162.195.228, 162.159.44.228, 172.64.35.228, 2606:4700:58::a29f:2ce4, 2803:f800:50::6ca2:c3e4, 2a06:98c1:50::ac40:23e4
  SOA             elliott.ns.cloudflare.com  dns@cloudflare.com  serial 2422151317
  MX              null MX
  TXT             v=spf1 -all
                  _k2n1y4vw3qtb4skdx9e7dxt97qrmmq9

Subdomains
  Wildcard        no
  Checked         121 names, 1 resolved
  Certificates    crt.sh (6 names seen)
  www.example.com  104.20.23.154, 172.66.147.243, 2606:4700:10::6814:179a, 2606:4700:10::ac42:93f3  [common,wordlist]

Hosts
  example.com  apex
    172.66.147.243  AS13335  CLOUDFLARENET - Cloudflare, Inc., US  US  Cloudflare
    104.20.23.154  AS13335  CLOUDFLARENET - Cloudflare, Inc., US  US  Cloudflare
    2606:4700:10::6814:179a
    2606:4700:10::ac42:93f3
    ports  22 filtered  25 filtered  53 open  80 open  110 filtered  143 filtered  443 open  465 filtered  587 filtered  993 filtered  995 filtered  8080 open 5ms  8443 open 5ms
  www.example.com  subdomain
    104.20.23.154  AS13335  CLOUDFLARENET - Cloudflare, Inc., US  US  Cloudflare
    172.66.147.243  AS13335  CLOUDFLARENET - Cloudflare, Inc., US  US  Cloudflare
    2606:4700:10::6814:179a
    2606:4700:10::ac42:93f3
    ports  22 filtered  25 filtered  53 open  80 open  110 filtered  143 filtered  443 open  465 filtered  587 filtered  993 filtered  995 filtered  8080 open 4ms  8443 open 5ms

Web
  https://example.com/
  Status          200
  Title           Example Domain
  Server          cloudflare
  Stack           Cloudflare
  Missing         strict-transport-security, content-security-policy, x-frame-options, x-content-type-options
  robots.txt      HTTP 404
  sitemap         HTTP 404
  security.txt    HTTP 404
  https://www.example.com/
  Status          200
  Title           Example Domain
  Server          cloudflare
  Stack           Cloudflare
  Missing         strict-transport-security, content-security-policy, x-frame-options, x-content-type-options

TLS
  example.com
  Protocol        TLSv1.3  TLS_AES_128_GCM_SHA256
  Subject         CN=example.com
  Issuer          CN=Cloudflare TLS Issuing ECC CA 3,O=SSL Corporation,C=US
  Validity        2026-11-24T23:48:34Z  →  2027-02-22T23:53:08Z
  SANs            example.com, *.example.com
  www.example.com
  Protocol        TLSv1.3  TLS_AES_128_GCM_SHA256
  Subject         CN=example.com
  Issuer          CN=Cloudflare TLS Issuing ECC CA 3,O=SSL Corporation,C=US
  Validity        2026-11-24T23:48:34Z  →  2027-02-22T23:53:08Z
  SANs            example.com, *.example.com

Mail
  MX              null (does not accept mail)
  Provider        none (high)
  SPF             valid -all
  DMARC           reject
  DKIM            empty p= (revoked) on 17 selectors
  MTA-STS         absent
  TLS-RPT         absent
  BIMI            absent

Registration
  Source          rdap
  Registrar       RESERVED-Internet Assigned Numbers Authority
  Created         1995-08-14T04:00:00Z
  Updated         2026-08-14T08:01:43Z
  Expires         2027-08-13T04:00:00Z
  Status          client delete prohibited
                  client transfer prohibited
                  client update prohibited
  NS              elliott.ns.cloudflare.com
                  hera.ns.cloudflare.com
```

Abbreviated JSON from the same kind of run (`dinf --json example.com`). Closed ports and repeated name-server addresses are omitted here; the real document includes them.

```json
{
  "schema_version": "1.1.0",
  "tool": {"name": "dinf", "version": "0.1.0"},
  "domain": "example.com",
  "privileges": {
    "uid": 1000,
    "euid": 1000,
    "root": false,
    "cap_net_raw": false,
    "icmp_mode": "unavailable",
    "ttl_observable": false
  },
  "warnings": [{
    "code": "icmp_unavailable",
    "check": "icmp_ping",
    "message": "ICMP ping and TTL-based OS hints were skipped because this process cannot open a raw ICMP socket..."
  }],
  "skipped": [
    {"check": "icmp_ping", "reason": "raw ICMP is not permitted and unprivileged ICMP is unavailable"},
    {"check": "ttl_os_hint", "reason": "TTL observation needs a raw ICMP socket (root or CAP_NET_RAW)"}
  ],
  "dns": {
    "resolver": "1.1.1.1:53",
    "provider": {"name": "Cloudflare", "confidence": "high", "evidence": "hera.ns.cloudflare.com, elliott.ns.cloudflare.com"},
    "dnssec": {"signed": true, "ds": true, "dnskey": true, "rrsig": true, "validated": true},
    "axfr": {"status": "refused"}
  },
  "summary": {
    "purpose": "placeholder",
    "narrative": "example.com looks like a placeholder page. DNS is hosted by Cloudflare. The site responds as \"Example Domain\". Mail is explicitly disabled with a null MX.",
    "hosting": ["DNS: Cloudflare", "cdn: Cloudflare"],
    "stack": ["Cloudflare"],
    "findings": [
      {"severity": "low", "title": "HSTS is not set", "detail": "The HTTPS response has no Strict-Transport-Security header."}
    ]
  },
  "mail": {
    "null_mx": true,
    "provider": {"name": "none", "confidence": "high", "evidence": "null MX"},
    "spf": {"present": true, "valid": true, "has_all": true, "all": "fail"},
    "dmarc": {"present": true, "valid": true, "policy": "reject"},
    "dkim": {"empty": 17, "records": []}
  },
  "rdap": {
    "source": "rdap",
    "registrar": "RESERVED-Internet Assigned Numbers Authority",
    "created": "1995-08-14T04:00:00Z",
    "expires": "2027-08-13T04:00:00Z"
  }
}
```

## Sample: github.com

```
dinf 0.1.0  github.com
2026-12-15 02:29:19 UTC   22.5s   schema 1.1.0

Warnings
  ICMP ping and TTL-based OS hints were skipped because this process cannot open a raw
  ICMP socket, and unprivileged ICMP is not permitted. Re-run with sudo, or grant
  CAP_NET_RAW: sudo setcap cap_net_raw+ep <path-to-dinf>. TCP connect checks do not
  need extra privileges. dinf does not send SYN probes.
Skipped: icmp_ping, ttl_os_hint

Summary
  github.com looks like a web application. DNS is hosted by Amazon Route 53, NS1. The
  site responds as "GitHub · Change is constant. GitHub keeps you ahead. · GitHub ·
  GitHub". Mail is handled by Microsoft 365. Notable: Certificate did not verify for
  dev.gtm.github.com.
  Role            web_application
  Hosting         DNS: Amazon Route 53, NS1; hosting: GitHub; cdn: Fastly; hosting: Microsoft; Mail: Microsoft 365
  Stack           GitHub, React
  Findings
    medium  Certificate did not verify for dev.gtm.github.com
      x509: certificate is valid for *.azureedge.net, not dev.gtm.github.com
    info    Sensitive-looking hostnames resolve
      admin.github.com, dev.gtm.github.com, test.github.com
```

DNS is Amazon Route 53 and NS1. The apex is GitHub on Fastly, mail is Microsoft 365, and a probed hostname presented a certificate for a different name.

## Sample: wordpress.org

```
dinf 0.1.0  wordpress.org
2026-12-15 02:29:41 UTC   47.0s   schema 1.1.0

Warnings
  ICMP ping and TTL-based OS hints were skipped because this process cannot open a raw
  ICMP socket, and unprivileged ICMP is not permitted. Re-run with sudo, or grant
  CAP_NET_RAW: sudo setcap cap_net_raw+ep <path-to-dinf>. TCP connect checks do not
  need extra privileges. dinf does not send SYN probes.
Skipped: icmp_ping, ttl_os_hint

Summary
  wordpress.org looks like a public website. DNS is hosted by Automattic. The site
  responds as "Blog Tool, Publishing Platform, and CMS | WordPress.org". Mail is
  handled by Automattic. No high-severity configuration issues stood out.
  Role            marketing_site
  Hosting         DNS: Automattic; hosting: Automattic; Mail: Automattic
  Stack           WooCommerce, WordPress, nginx
  Findings
    low     X-Content-Type-Options is not set
      The response does not send nosniff.
    info    No Content-Security-Policy
      The homepage response did not include a Content-Security-Policy header.
    info    Wildcard DNS is enabled
      Names that only matched the wildcard were left out of the host list.
```

Wildcard DNS is detected (109 wordlist names matched the apex addresses and were dropped). The homepage fingerprints as WordPress and nginx, and mail is Automattic's own servers.

## Development

```
make test
make build
make build-all
```

Parsers and inference (SPF, DMARC, nameserver and MX providers, fingerprints, wildcard filtering) are covered by `go test ./...`.
