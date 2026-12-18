package web

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/trawn3333/dinf/internal/model"
	"github.com/trawn3333/dinf/internal/stable"
	"github.com/trawn3333/dinf/internal/textutil"
)

// Client does not verify certificates so a misconfigured site can still be fingerprinted.
// The TLS section reports verification separately.
func Client() *http.Client {
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 0,
		}).DialContext,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10},
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 8 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DisableKeepAlives:     true,
		MaxIdleConns:          8,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   12 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Probe fetches HTTPS, then HTTP, and follows a short redirect chain.
// When docs is true, robots.txt, sitemap.xml, and security.txt are fetched on this host.
func Probe(ctx context.Context, client *http.Client, host, userAgent string, docs bool) model.Web {
	out := blankWeb(host)
	if client == nil {
		client = Client()
	}
	var page *page
	var err error
	for _, scheme := range []string{"https", "http"} {
		page, err = follow(ctx, client, scheme+"://"+host+"/", userAgent)
		if err == nil {
			break
		}
	}
	if err != nil || page == nil {
		if err != nil {
			out.Error = "failed to retrieve: " + stable.SanitizeError(err.Error())
		} else {
			out.Error = "failed to retrieve: no response"
		}
		out.Retrieval = model.StatusFailed
		out.URL = "https://" + host + "/"
		return out
	}
	out.Retrieval = model.StatusOK
	out.URL = page.URL
	out.FinalURL = page.Final
	out.Status = page.Status
	out.Redirects = page.Redirects
	out.Downgraded = page.Downgraded
	out.Title = Title(page.Body)
	out.Excerpt = Excerpt(page.Body, 280)
	out.Server = page.Headers["server"]
	out.PoweredBy = page.Headers["x-powered-by"]
	out.Via = page.Headers["via"]
	out.Headers = interesting(page.Headers)
	out.SecurityHeaders = security(page.Headers)
	out.Cookies = page.Cookies
	out.Technologies = Match(Input{
		Headers:   page.Headers,
		Cookies:   cookieNames(page.Cookies),
		Body:      page.Body,
		Generator: Generator(page.Body),
	})
	if docs && out.Error == "" {
		origin := originOf(page.URL, host)
		out.Robots = fetchDoc(ctx, client, origin+"/robots.txt", userAgent, false)
		out.Sitemap = fetchDoc(ctx, client, origin+"/sitemap.xml", userAgent, true)
		sec := fetchDoc(ctx, client, origin+"/.well-known/security.txt", userAgent, false)
		if sec == nil || !sec.Present {
			alt := fetchDoc(ctx, client, origin+"/security.txt", userAgent, false)
			if alt != nil && alt.Present {
				sec = alt
			}
		}
		out.SecurityTxt = sec
	}
	return out
}

func blankWeb(host string) model.Web {
	return model.Web{
		Host:            host,
		Redirects:       []model.Redirect{},
		Headers:         map[string]string{},
		SecurityHeaders: model.BlankSecurityHeaders(),
		Cookies:         []model.Cookie{},
		Technologies:    []model.Technology{},
	}
}

type page struct {
	URL        string
	Final      string
	Status     int
	Redirects  []model.Redirect
	Downgraded bool
	Headers    map[string]string
	Cookies    []model.Cookie
	Body       string
}

func follow(ctx context.Context, client *http.Client, rawURL, ua string) (*page, error) {
	current := rawURL
	var redirects []model.Redirect
	var lastScheme = schemeOf(rawURL)
	var pg *page
	for hop := 0; hop < 6; hop++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, current, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", ua)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		resp, err := stable.DoHTTP(ctx, client, req)
		if err != nil {
			return nil, err
		}
		headers := flatten(resp.Header)
		cookies := cookiesFrom(resp.Header)
		if resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.StatusCode != 304 {
			loc := resp.Header.Get("Location")
			resp.Body.Close()
			next := resolveRef(current, loc)
			redirects = append(redirects, model.Redirect{Status: resp.StatusCode, URL: current, Location: next})
			if schemeOf(current) == "https" && schemeOf(next) == "http" {
				pg = &page{Downgraded: true}
			}
			current = next
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		resp.Body.Close()
		downgraded := false
		if pg != nil {
			downgraded = pg.Downgraded
		}
		for _, r := range redirects {
			if schemeOf(r.URL) == "https" && schemeOf(r.Location) == "http" {
				downgraded = true
			}
		}
		_ = lastScheme
		return &page{
			URL:        rawURL,
			Final:      current,
			Status:     resp.StatusCode,
			Redirects:  redirects,
			Downgraded: downgraded,
			Headers:    headers,
			Cookies:    cookies,
			Body:       string(body),
		}, nil
	}
	if redirects == nil {
		redirects = []model.Redirect{}
	}
	return &page{URL: rawURL, Final: current, Redirects: redirects}, nil
}

func fetchDoc(ctx context.Context, client *http.Client, rawURL, ua string, sitemap bool) *model.Doc {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return &model.Doc{URL: rawURL}
	}
	req.Header.Set("User-Agent", ua)
	resp, err := stable.DoHTTP(ctx, client, req)
	if err != nil {
		return &model.Doc{URL: rawURL, Retrieval: model.StatusFailed, Error: "failed to retrieve: " + stable.SanitizeError(err.Error())}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	doc := &model.Doc{
		URL:       rawURL,
		Status:    resp.StatusCode,
		Present:   resp.StatusCode == 200 && len(body) > 0,
		Bytes:     len(body),
		Excerpt:   textutil.OneLine(string(body), 240),
		Retrieval: model.StatusEmpty,
	}
	if doc.Present {
		doc.Retrieval = model.StatusOK
	}
	if sitemap && doc.Present {
		doc.Locations = strings.Count(strings.ToLower(string(body)), "<loc>")
	}
	return doc
}

func flatten(h http.Header) map[string]string {
	out := map[string]string{}
	for k, vals := range h {
		if strings.EqualFold(k, "Set-Cookie") || strings.EqualFold(k, "Cookie") {
			continue
		}
		joined := strings.Join(vals, ", ")
		joined, _ = textutil.Clip(joined, 400)
		out[strings.ToLower(k)] = joined
	}
	return out
}

func interesting(h map[string]string) map[string]string {
	keep := []string{
		"server", "x-powered-by", "via", "cf-cache-status",
		"x-vercel-cache", "x-aspnet-version",
		"x-aspnetmvc-version", "x-drupal-cache", "x-generator", "x-shopid", "x-sucuri-id",
		"x-cdn", "content-type", "link",
	}
	out := map[string]string{}
	for _, k := range keep {
		if v := h[k]; v != "" {
			out[k], _ = textutil.Clip(v, 300)
		}
	}
	return out
}

func security(h map[string]string) map[string]model.SecHeader {
	out := model.BlankSecurityHeaders()
	for name := range out {
		v := h[name]
		if v == "" {
			continue
		}
		clipped, trunc := textutil.Clip(v, 400)
		out[name] = model.SecHeader{Present: true, Value: clipped, Truncated: trunc}
	}
	return out
}

func cookiesFrom(h http.Header) []model.Cookie {
	var out []model.Cookie
	for _, raw := range h.Values("Set-Cookie") {
		c, ok := ParseSetCookie(raw)
		if !ok {
			continue
		}
		out = append(out, c)
		if len(out) >= 20 {
			break
		}
	}
	if out == nil {
		return []model.Cookie{}
	}
	return out
}

func cookieNames(cs []model.Cookie) []string {
	out := make([]string, 0, len(cs))
	for _, c := range cs {
		out = append(out, c.Name)
	}
	return out
}

func resolveRef(base, loc string) string {
	if loc == "" {
		return base
	}
	if strings.Contains(loc, "://") {
		return loc
	}
	// relative
	i := strings.Index(base, "://")
	if i < 0 {
		return loc
	}
	rest := base[i+3:]
	slash := strings.IndexByte(rest, '/')
	var origin, path string
	if slash < 0 {
		origin = base
		path = "/"
	} else {
		origin = base[:i+3+slash]
		path = rest[slash:]
	}
	if strings.HasPrefix(loc, "//") {
		return schemeOf(base) + ":" + loc
	}
	if strings.HasPrefix(loc, "/") {
		return origin + loc
	}
	dir := path
	if j := strings.LastIndex(dir, "/"); j >= 0 {
		dir = dir[:j+1]
	}
	return origin + dir + loc
}

func schemeOf(raw string) string {
	if strings.HasPrefix(raw, "https://") {
		return "https"
	}
	if strings.HasPrefix(raw, "http://") {
		return "http"
	}
	return ""
}

func originOf(raw, host string) string {
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		s := schemeOf(raw)
		return s + "://" + host
	}
	return "https://" + host
}
