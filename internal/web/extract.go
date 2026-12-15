package web

import (
	"html"
	"strings"

	"github.com/trawn3333/dinf/internal/model"
	"github.com/trawn3333/dinf/internal/textutil"
)

// Title returns the text of the first title element.
func Title(html string) string {
	lower := strings.ToLower(html)
	i := strings.Index(lower, "<title")
	if i < 0 {
		return ""
	}
	gt := strings.Index(html[i:], ">")
	if gt < 0 {
		return ""
	}
	rest := html[i+gt+1:]
	j := strings.Index(strings.ToLower(rest), "</title>")
	if j < 0 {
		return ""
	}
	return textutil.OneLine(unescape(stripTags(rest[:j])), 200)
}

// Generator returns a meta generator content value.
func Generator(doc string) string {
	lower := strings.ToLower(doc)
	from := 0
	for {
		i := strings.Index(lower[from:], "<meta")
		if i < 0 {
			return ""
		}
		i += from
		end := strings.Index(lower[i:], ">")
		if end < 0 {
			return ""
		}
		tag := doc[i : i+end]
		from = i + end + 1
		if !strings.Contains(strings.ToLower(tag), "generator") {
			continue
		}
		if v := attr(tag, "content"); v != "" {
			return textutil.OneLine(unescape(v), 160)
		}
	}
}

func attr(tag, name string) string {
	lower := strings.ToLower(tag)
	key := name + "="
	i := strings.Index(lower, key)
	if i < 0 {
		return ""
	}
	rest := strings.TrimSpace(tag[i+len(key):])
	if rest == "" {
		return ""
	}
	quote := rest[0]
	if quote == '"' || quote == '\'' {
		if j := strings.IndexByte(rest[1:], quote); j >= 0 {
			return rest[1 : 1+j]
		}
		return ""
	}
	end := strings.IndexAny(rest, " \t>")
	if end < 0 {
		return rest
	}
	return rest[:end]
}

// Excerpt is visible text with scripts and styles removed.
func Excerpt(doc string, n int) string {
	s := doc
	lower := strings.ToLower(s)
	for _, pair := range []string{"script", "style", "noscript"} {
		s = cutBlocks(s, lower, pair)
		lower = strings.ToLower(s)
	}
	return textutil.OneLine(unescape(stripTags(s)), n)
}

func cutBlocks(s, lower, tag string) string {
	open := "<" + tag
	close := "</" + tag + ">"
	var b strings.Builder
	for {
		i := strings.Index(lower, open)
		if i < 0 {
			b.WriteString(s)
			break
		}
		b.WriteString(s[:i])
		j := strings.Index(lower[i:], close)
		if j < 0 {
			break
		}
		next := i + j + len(close)
		s = s[next:]
		lower = lower[next:]
	}
	return b.String()
}

func stripTags(s string) string {
	var b strings.Builder
	in := false
	for _, r := range s {
		switch {
		case r == '<':
			in = true
			b.WriteByte(' ')
		case r == '>':
			in = false
		case !in:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func unescape(s string) string {
	return html.UnescapeString(s)
}

// ParseSetCookie keeps the name and flags and drops the value.
func ParseSetCookie(raw string) (model.Cookie, bool) {
	parts := strings.Split(raw, ";")
	if len(parts) == 0 {
		return model.Cookie{}, false
	}
	nv := strings.SplitN(strings.TrimSpace(parts[0]), "=", 2)
	name := strings.TrimSpace(nv[0])
	if name == "" {
		return model.Cookie{}, false
	}
	c := model.Cookie{Name: name}
	for _, p := range parts[1:] {
		a := strings.TrimSpace(p)
		al := strings.ToLower(a)
		switch {
		case al == "secure":
			c.Secure = true
		case al == "httponly":
			c.HTTPOnly = true
		case strings.HasPrefix(al, "samesite="):
			c.SameSite = strings.TrimSpace(a[len("samesite="):])
		}
	}
	return c, true
}
