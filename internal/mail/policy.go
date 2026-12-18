package mail

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/trawn3333/dinf/internal/model"
	"github.com/trawn3333/dinf/internal/stable"
	"github.com/trawn3333/dinf/internal/textutil"
)

// UsableDKIM reports whether a selector published a key or a CNAME.
// An empty p= is a revoked key and is not usable.
func UsableDKIM(rec string) bool {
	rec = strings.TrimSpace(rec)
	if strings.HasPrefix(rec, "CNAME ") && len(strings.TrimSpace(strings.TrimPrefix(rec, "CNAME "))) > 0 {
		return true
	}
	tags := ParseTags(rec)
	return strings.TrimSpace(tags["p"]) != ""
}

// DKIMSelectors are common selectors. A miss does not mean DKIM is absent.
func DKIMSelectors() []string {
	return []string{
		"google", "selector1", "selector2", "s1", "s2", "k1", "k2", "k3",
		"default", "dkim", "mail", "mandrill", "cm", "pic", "protonmail", "zoho", "smtp",
	}
}

// ParseMTASTSTXT reads a _mta-sts TXT record.
func ParseMTASTSTXT(txt string) (id string, ok bool) {
	tags := ParseTags(txt)
	if !strings.EqualFold(tags["v"], "STSv1") {
		return "", false
	}
	return tags["id"], true
}

// ParseMTASTSPolicy reads an MTA-STS policy body.
func ParseMTASTSPolicy(body string) (mode string, mx []string, maxAge int) {
	sc := bufio.NewScanner(strings.NewReader(body))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		switch key {
		case "mode":
			mode = strings.ToLower(val)
		case "mx":
			if val != "" {
				mx = append(mx, val)
			}
		case "max_age":
			n, err := strconv.Atoi(val)
			if err == nil {
				maxAge = n
			}
		}
	}
	if mx == nil {
		mx = []string{}
	}
	return mode, mx, maxAge
}

// ParseTLSRPT parses a _smtp._tls TXT record.
func ParseTLSRPT(txt string) model.TLSRPT {
	out := model.TLSRPT{RUA: []string{}}
	tags := ParseTags(txt)
	if !strings.EqualFold(tags["v"], "TLSRPTv1") {
		return out
	}
	out.Present = true
	out.Record = strings.TrimSpace(txt)
	out.RUA = splitList(tags["rua"])
	return out
}

// ParseBIMI parses a default._bimi TXT record.
func ParseBIMI(txt string) model.BIMI {
	tags := ParseTags(txt)
	if !strings.EqualFold(tags["v"], "BIMI1") {
		return model.BIMI{}
	}
	return model.BIMI{
		Present:   true,
		Record:    strings.TrimSpace(txt),
		Location:  tags["l"],
		Authority: tags["a"],
	}
}

// FetchMTASTS loads the HTTPS policy when the TXT record is present.
func FetchMTASTS(ctx context.Context, domain, txt string) model.MTASTS {
	out := model.MTASTS{MX: []string{}, TXT: strings.TrimSpace(txt)}
	id, ok := ParseMTASTSTXT(txt)
	if !ok {
		return out
	}
	out.Present = true
	out.ID = id
	client := &http.Client{Timeout: 8 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://mta-sts."+domain+"/.well-known/mta-sts.txt", nil)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	req.Header.Set("User-Agent", "dinf")
	resp, err := client.Do(req)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		out.Error = err.Error()
		return out
	}
	if resp.StatusCode != 200 {
		out.Error = fmt.Sprintf("policy HTTP %d", resp.StatusCode)
		return out
	}
	policy := string(body)
	out.Policy = textutil.OneLine(policy, 500)
	if _, truncated := textutil.Clip(policy, 500); truncated {
		out.Policy = textutil.OneLine(policy, 500)
	}
	mode, mx, age := ParseMTASTSPolicy(policy)
	out.Mode = mode
	out.MX = mx
	out.MaxAge = age
	return out
}

// Software guesses the MTA from an SMTP banner.
func Software(banner string) string {
	b := strings.ToLower(banner)
	switch {
	case strings.Contains(b, "gsmtp"):
		return "Google"
	case strings.Contains(b, "microsoft") || strings.Contains(b, "outlook.com"):
		return "Microsoft Exchange"
	case strings.Contains(b, "postfix"):
		return "Postfix"
	case strings.Contains(b, "exim"):
		return "Exim"
	case strings.Contains(b, "sendmail"):
		return "Sendmail"
	case strings.Contains(b, "proton"):
		return "Proton"
	case strings.Contains(b, "haraka"):
		return "Haraka"
	case strings.Contains(b, "mimecast"):
		return "Mimecast"
	case strings.Contains(b, "proofpoint"):
		return "Proofpoint"
	case strings.Contains(b, "amazonses"), strings.Contains(b, "amazon ses"):
		return "Amazon SES"
	default:
		return ""
	}
}

// SMTPCheck reads the banner, sends EHLO, and attempts STARTTLS when offered.
func SMTPCheck(ctx context.Context, host string) model.SMTP {
	out := model.SMTP{Host: host, Port: 25, EHLO: []string{}}
	dialer := net.Dialer{Timeout: 5 * time.Second}
	var conn net.Conn
	err := stable.Do(ctx, func() error {
		var e error
		conn, e = dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, "25"))
		return e
	})
	if err != nil {
		out.Error = "failed to retrieve: dial tcp " + host + ":25: " + dialCause(stable.SanitizeError(err.Error()))
		return out
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	reader := bufio.NewReader(conn)
	bannerLines, err := readSMTP(reader)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	if len(bannerLines) > 0 {
		out.Banner = trimCode(bannerLines[0])
		out.Software = Software(out.Banner)
	}
	if _, err := fmt.Fprintf(conn, "EHLO dinf.invalid\r\n"); err != nil {
		out.Error = err.Error()
		return out
	}
	ehlo, err := readSMTP(reader)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	for _, line := range ehlo {
		cap := trimCode(line)
		if cap == "" {
			continue
		}
		out.EHLO = append(out.EHLO, cap)
		if strings.EqualFold(cap, "STARTTLS") || strings.HasPrefix(strings.ToUpper(cap), "STARTTLS ") {
			out.STARTTLS = true
		}
	}
	if !out.STARTTLS {
		fmt.Fprintf(conn, "QUIT\r\n")
		return out
	}
	if _, err := fmt.Fprintf(conn, "STARTTLS\r\n"); err != nil {
		out.Error = err.Error()
		return out
	}
	ready, err := readSMTP(reader)
	if err != nil || len(ready) == 0 || !strings.HasPrefix(ready[0], "220") {
		if err != nil {
			out.Error = err.Error()
		} else if len(ready) > 0 {
			out.Error = "STARTTLS refused: " + ready[0]
		}
		return out
	}
	tlsConn := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		out.Error = "starttls handshake: " + err.Error()
		return out
	}
	state := tlsConn.ConnectionState()
	out.TLSProtocol = tlsVersion(state.Version)
	out.TLSCipher = tls.CipherSuiteName(state.CipherSuite)
	if len(state.PeerCertificates) > 0 {
		out.CertificateIssuer = state.PeerCertificates[0].Issuer.String()
	}
	fmt.Fprintf(tlsConn, "QUIT\r\n")
	return out
}

func readSMTP(r *bufio.Reader) ([]string, error) {
	var lines []string
	for i := 0; i < 40; i++ {
		line, err := r.ReadString('\n')
		if err != nil {
			return lines, err
		}
		line = strings.TrimRight(line, "\r\n")
		lines = append(lines, line)
		if len(line) < 4 || line[3] == ' ' {
			return lines, nil
		}
	}
	return lines, nil
}

func trimCode(line string) string {
	if len(line) >= 4 && line[3] == ' ' || (len(line) >= 4 && line[3] == '-') {
		return strings.TrimSpace(line[4:])
	}
	return strings.TrimSpace(line)
}

func dialCause(msg string) string {
	if i := strings.LastIndex(msg, ": "); i >= 0 {
		return msg[i+2:]
	}
	return msg
}

func tlsVersion(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS10:
		return "TLSv1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}
