// Package ct collects names from certificate transparency logs.
package ct

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/trawn3333/dinf/internal/model"
	"github.com/trawn3333/dinf/internal/normalize"
	"github.com/trawn3333/dinf/internal/stable"
)

// Result is a passive name list. Source is crt.sh or certspotter.
type Result struct {
	Names        []string
	Seen         int
	Source       string
	Retrieval    string
	Error        string
	WildcardCert bool
}

// Lookup tries crt.sh, then Cert Spotter if crt.sh fails.
func Lookup(ctx context.Context, domain string) Result {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	names, seen, wild, err := fromJSON(ctx, "https://crt.sh/?q=%25."+domain+"&output=json&exclude=expired", domain, true)
	if err == nil && (len(names) > 0 || wild) {
		return Result{Names: names, Seen: seen, Source: "ct", Retrieval: model.StatusOK, WildcardCert: wild}
	}
	first := "crt.sh returned no names"
	if err != nil {
		first = "crt.sh: " + err.Error()
	}
	names, seen, wild, err = fromJSON(ctx, "https://api.certspotter.com/v1/issuances?domain="+domain+"&include_subdomains=true&expand=dns_names", domain, false)
	if err == nil && (len(names) > 0 || wild) {
		return Result{Names: names, Seen: seen, Source: "ct", Retrieval: model.StatusOK, WildcardCert: wild}
	}
	second := "certspotter failed"
	if err != nil {
		second = "certspotter: " + err.Error()
	}
	return Result{Names: []string{}, Retrieval: model.StatusFailed, Error: "failed to retrieve: " + stable.SanitizeError(first+"; "+second)}
}

func fromJSON(ctx context.Context, url, domain string, crtsh bool) ([]string, int, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, false, err
	}
	req.Header.Set("User-Agent", "dinf")
	req.Header.Set("Accept", "application/json")
	resp, err := stable.DoHTTP(ctx, http.DefaultClient, req)
	if err != nil {
		return nil, 0, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, 0, false, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, 8<<20))
	tok, err := dec.Token()
	if err != nil {
		return nil, 0, false, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return nil, 0, false, fmt.Errorf("unexpected JSON")
	}
	seen := 0
	acc := map[string]struct{}{}
	wild := false
	for dec.More() {
		if crtsh {
			var row struct {
				NameValue  string `json:"name_value"`
				CommonName string `json:"common_name"`
			}
			if err := dec.Decode(&row); err != nil {
				break
			}
			seen++
			addNames(acc, &wild, domain, row.NameValue, row.CommonName)
		} else {
			var row struct {
				DNSNames []string `json:"dns_names"`
			}
			if err := dec.Decode(&row); err != nil {
				break
			}
			seen++
			addNames(acc, &wild, domain, row.DNSNames...)
		}
		if len(acc) >= 400 {
			break
		}
	}
	out := make([]string, 0, len(acc))
	for name := range acc {
		out = append(out, name)
	}
	sort.Strings(out)
	return out, seen, wild, nil
}

func addNames(acc map[string]struct{}, wildcard *bool, domain string, blobs ...string) {
	for _, blob := range blobs {
		for _, part := range strings.FieldsFunc(blob, func(r rune) bool {
			return r == '\n' || r == '\r' || r == ',' || r == ' '
		}) {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if strings.HasPrefix(part, "*.") {
				*wildcard = true
				part = strings.TrimPrefix(part, "*.")
			}
			part = normalize.Host(part)
			if !normalize.Under(part, domain) || part == domain {
				continue
			}
			acc[part] = struct{}{}
		}
	}
}
