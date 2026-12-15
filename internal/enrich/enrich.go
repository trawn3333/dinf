// Package enrich calls optional APIs. Keys are never required and never logged.
package enrich

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/trawn3333/dinf/internal/normalize"
)

// Scrub removes an API key from an error string.
func Scrub(msg, key string) string {
	if key == "" || msg == "" {
		return msg
	}
	return strings.ReplaceAll(msg, key, "REDACTED")
}

// SecurityTrails lists passive subdomain labels when SECURITYTRAILS_API_KEY is set.
func SecurityTrails(ctx context.Context, domain, key string) ([]string, error) {
	if key == "" {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	endpoint := "https://api.securitytrails.com/v1/domain/" + url.PathEscape(domain) + "/subdomains"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("APIKEY", key)
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("securitytrails: %s", Scrub(err.Error(), key))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("securitytrails: HTTP %d", resp.StatusCode)
	}
	var doc struct {
		Subdomains []string `json:"subdomains"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("securitytrails: %s", Scrub(err.Error(), key))
	}
	var out []string
	for _, label := range doc.Subdomains {
		name := normalize.Host(label + "." + domain)
		if normalize.Under(name, domain) && name != domain {
			out = append(out, name)
		}
	}
	return out, nil
}

// Shodan is a small slice of a Shodan host record.
type Shodan struct {
	Org     string
	OS      string
	Country string
	ASN     string
	Ports   []int
}

// ShodanHost looks up one address when SHODAN_API_KEY is set.
func ShodanHost(ctx context.Context, ip, key string) (Shodan, error) {
	var out Shodan
	if key == "" {
		return out, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	u, err := url.Parse("https://api.shodan.io/shodan/host/" + url.PathEscape(ip))
	if err != nil {
		return out, err
	}
	q := u.Query()
	q.Set("key", key)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return out, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return out, fmt.Errorf("shodan: %s", Scrub(err.Error(), key))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		return out, fmt.Errorf("shodan: HTTP %d", resp.StatusCode)
	}
	var doc struct {
		Org     string `json:"org"`
		OS      string `json:"os"`
		Country string `json:"country_code"`
		ASN     string `json:"asn"`
		Ports   []int  `json:"ports"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return out, fmt.Errorf("shodan: bad json")
	}
	out.Org = doc.Org
	out.OS = doc.OS
	out.Country = doc.Country
	out.ASN = doc.ASN
	out.Ports = doc.Ports
	return out, nil
}
