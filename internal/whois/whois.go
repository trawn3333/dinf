// Package whois loads registration data from RDAP, then the WHOIS protocol.
package whois

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/trawn3333/dinf/internal/model"
	"github.com/trawn3333/dinf/internal/normalize"
	"github.com/trawn3333/dinf/internal/stable"
)

// Lookup prefers RDAP and falls back to WHOIS port 43.
func Lookup(ctx context.Context, domain string) model.RDAP {
	out := model.RDAP{Status: []string{}, Nameservers: []string{}, Retrieval: model.StatusFailed}
	if rdap, err := lookupRDAP(ctx, domain); err == nil && (rdap.Registrar != "" || rdap.Created != "" || len(rdap.Nameservers) > 0) {
		rdap.Retrieval = model.StatusOK
		return rdap
	} else if err != nil {
		out.Error = "failed to retrieve: rdap: " + stable.SanitizeError(err.Error())
	}
	text, err := queryWHOIS(ctx, "whois.iana.org", domain)
	if err != nil {
		if out.Error != "" {
			out.Error += "; "
		}
		out.Error += "failed to retrieve: whois: " + stable.SanitizeError(err.Error())
		return out
	}
	parsed, refer := ParseWHOIS(text)
	if refer != "" && !strings.EqualFold(refer, "whois.iana.org") {
		body, err := queryWHOIS(ctx, refer, domain)
		if err == nil {
			next, _ := ParseWHOIS(body)
			parsed = mergeWHOIS(parsed, next)
		}
	}
	if parsed.Registrar == "" && parsed.Created == "" && len(parsed.Nameservers) == 0 {
		if out.Error == "" {
			out.Error = "registration data unavailable"
		}
		return out
	}
	parsed.Source = "whois"
	parsed.Retrieval = model.StatusOK
	if parsed.Status == nil {
		parsed.Status = []string{}
	}
	if parsed.Nameservers == nil {
		parsed.Nameservers = []string{}
	}
	return parsed
}

func lookupRDAP(ctx context.Context, domain string) (model.RDAP, error) {
	out := model.RDAP{Source: "rdap", Status: []string{}, Nameservers: []string{}}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://rdap.org/domain/"+domain, nil)
	if err != nil {
		return out, err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "dinf")
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := stable.DoHTTP(ctx, client, req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return out, err
	}
	if resp.StatusCode >= 400 {
		return out, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var doc rdapDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return out, err
	}
	if doc.ErrorCode != 0 {
		return out, fmt.Errorf("%s", doc.Title)
	}
	out.Status = doc.Status
	if out.Status == nil {
		out.Status = []string{}
	}
	for _, ns := range doc.Nameservers {
		if h := normalize.Host(ns.LDHName); h != "" {
			out.Nameservers = append(out.Nameservers, h)
		}
	}
	for _, ev := range doc.Events {
		switch strings.ToLower(ev.Action) {
		case "registration":
			out.Created = ev.Date
		case "expiration":
			out.Expires = ev.Date
		case "last changed":
			out.Updated = ev.Date
		}
	}
	out.Registrar = registrarName(doc.Entities)
	return out, nil
}

type rdapDoc struct {
	Status      []string `json:"status"`
	Nameservers []struct {
		LDHName string `json:"ldhName"`
	} `json:"nameservers"`
	Events []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
	Entities  []rdapEntity `json:"entities"`
	ErrorCode int          `json:"errorCode"`
	Title     string       `json:"title"`
}

type rdapEntity struct {
	Roles []string        `json:"roles"`
	Vcard json.RawMessage `json:"vcardArray"`
}

func registrarName(entities []rdapEntity) string {
	for _, e := range entities {
		reg := false
		for _, role := range e.Roles {
			if strings.EqualFold(role, "registrar") {
				reg = true
			}
		}
		if !reg {
			continue
		}
		if name := vcardFN(e.Vcard); name != "" {
			return name
		}
	}
	return ""
}

func vcardFN(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var arr []json.RawMessage
	if json.Unmarshal(raw, &arr) != nil || len(arr) < 2 {
		return ""
	}
	var props [][]json.RawMessage
	if json.Unmarshal(arr[1], &props) != nil {
		return ""
	}
	for _, p := range props {
		if len(p) < 4 {
			continue
		}
		var key, val string
		_ = json.Unmarshal(p[0], &key)
		_ = json.Unmarshal(p[3], &val)
		if strings.EqualFold(key, "fn") && val != "" {
			return val
		}
	}
	return ""
}

func queryWHOIS(ctx context.Context, server, query string) (string, error) {
	d := net.Dialer{Timeout: 6 * time.Second}
	var conn net.Conn
	err := stable.Do(ctx, func() error {
		var e error
		conn, e = d.DialContext(ctx, "tcp", net.JoinHostPort(server, "43"))
		return e
	})
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := fmt.Fprintf(conn, "%s\r\n", query); err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(conn, 256*1024))
	if err != nil && len(b) == 0 {
		return "", err
	}
	return string(b), nil
}

// ParseWHOIS extracts common registration fields and a referral server.
func ParseWHOIS(s string) (model.RDAP, string) {
	out := model.RDAP{Source: "whois", Status: []string{}, Nameservers: []string{}}
	var refer string
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "%") || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		if val == "" {
			continue
		}
		switch key {
		case "registrar":
			if out.Registrar == "" {
				out.Registrar = val
			}
		case "creation date", "created", "registered", "registered on", "registration date":
			if out.Created == "" {
				out.Created = val
			}
		case "registry expiry date", "registrar registration expiration date", "expiry date", "expiration date", "expires", "expire", "paid-till":
			if out.Expires == "" {
				out.Expires = val
			}
		case "updated date", "last updated", "changed", "last modified":
			if out.Updated == "" {
				out.Updated = val
			}
		case "name server", "nserver", "nameserver":
			host := normalize.Host(strings.Fields(val)[0])
			if host != "" {
				out.Nameservers = append(out.Nameservers, host)
			}
		case "refer", "whois", "whois server", "registrar whois server":
			refer = hostOf(val)
		case "domain status", "status":
			out.Status = append(out.Status, strings.Fields(val)[0])
		}
	}
	return out, refer
}

func hostOf(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "whois://")
	if i := strings.IndexAny(s, " /"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSuffix(strings.ToLower(s), ".")
}

func mergeWHOIS(a, b model.RDAP) model.RDAP {
	if b.Registrar != "" {
		a.Registrar = b.Registrar
	}
	if b.Created != "" {
		a.Created = b.Created
	}
	if b.Updated != "" {
		a.Updated = b.Updated
	}
	if b.Expires != "" {
		a.Expires = b.Expires
	}
	if len(b.Nameservers) > 0 {
		a.Nameservers = b.Nameservers
	}
	if len(b.Status) > 0 {
		a.Status = b.Status
	}
	a.Source = "whois"
	return a
}
