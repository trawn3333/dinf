// Package stable rounds timings, retries transient failures, and sorts reports
// so two JSON runs of an unchanged domain can be diffed.
package stable

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	// Attempts is the first try plus two retries.
	Attempts = 3
	// BucketMS is the latency granularity. Values round to the nearest multiple.
	BucketMS int64 = 50
)

// RoundMS rounds a duration in milliseconds to the nearest 50ms.
// Negative values and zero stay zero. 1–24 rounds to 0, 25–74 to 50.
func RoundMS(ms int64) int64 {
	if ms <= 0 {
		return 0
	}
	return ((ms + BucketMS/2) / BucketMS) * BucketMS
}

// Transient reports whether err is worth retrying: timeouts, reset connections,
// DNS SERVFAIL, and HTTP 429/5xx. A refused connection is a result, not a blip.
func Transient(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, s := range []string{
		"timeout", "temporar", "connection reset", "broken pipe", "eof",
		"servfail", "server failure", "http 429", "http 500", "http 502",
		"http 503", "http 504",
	} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// Do calls fn up to Attempts times. Non-transient errors return immediately.
func Do(ctx context.Context, fn func() error) error {
	var err error
	for i := 0; i < Attempts; i++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err = fn()
		if err == nil || !Transient(err) || i == Attempts-1 {
			return err
		}
		wait := time.Duration(200*(i+1)) * time.Millisecond
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return err
}

// DoHTTP performs req with retries. 429 and 5xx are retried. The caller must
// close a non-nil body when err is nil.
func DoHTTP(ctx context.Context, client *http.Client, req *http.Request) (*http.Response, error) {
	if client == nil {
		client = http.DefaultClient
	}
	var resp *http.Response
	err := Do(ctx, func() error {
		cloned := req.Clone(ctx)
		var e error
		resp, e = client.Do(cloned)
		if e != nil {
			return e
		}
		code := resp.StatusCode
		if code == 429 || code >= 500 {
			resp.Body.Close()
			resp = nil
			return fmt.Errorf("HTTP %d", code)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return resp, nil
}

var (
	v4Local = regexp.MustCompile(`(?:\d{1,3}\.){3}\d{1,3}:\d+->`)
	v6Local = regexp.MustCompile(`\[[0-9a-fA-F:]+\]:\d+->`)
	viaCF   = regexp.MustCompile(`1\.1 [0-9a-fA-F]+\.cloudfront\.net`)
)

// SanitizeError removes ephemeral local ports from dial errors so retries and
// later runs produce the same text.
func SanitizeError(s string) string {
	s = v4Local.ReplaceAllString(s, "")
	s = v6Local.ReplaceAllString(s, "")
	return strings.Join(strings.Fields(s), " ")
}

// NormalizeURL drops per-request SSO parameters that change on every fetch.
func NormalizeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.RawQuery == "" {
		return raw
	}
	q := u.Query()
	for _, k := range []string{"RelayState", "SAMLRequest", "Sig", "Signature"} {
		q.Del(k)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// NormalizeVia removes CloudFront cache-node ids from a Via header.
func NormalizeVia(s string) string {
	return viaCF.ReplaceAllString(s, "1.1 cloudfront.net")
}
