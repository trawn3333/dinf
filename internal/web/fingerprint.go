package web

import (
	"sort"
	"strings"

	"github.com/trawn3333/dinf/internal/model"
)

// Input is the material a fingerprint can see. Header keys must already be lower-case.
type Input struct {
	Headers   map[string]string
	Cookies   []string
	Body      string
	Generator string
}

// Match returns every signature that hits, stable-sorted.
func Match(in Input) []model.Technology {
	body := strings.ToLower(in.Body)
	gen := strings.ToLower(in.Generator)
	headers := map[string]string{}
	for k, v := range in.Headers {
		headers[strings.ToLower(k)] = strings.ToLower(v)
	}
	var cookies []string
	for _, c := range in.Cookies {
		cookies = append(cookies, strings.ToLower(c))
	}
	var out []model.Technology
	for _, sig := range signatures() {
		ev, ok := matchSig(sig, headers, cookies, body, gen)
		if !ok {
			continue
		}
		out = append(out, model.Technology{
			Name:       sig.Name,
			Category:   sig.Category,
			Confidence: sig.Confidence,
			Evidence:   ev,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Category == out[j].Category {
			return out[i].Name < out[j].Name
		}
		return out[i].Category < out[j].Category
	})
	if out == nil {
		return []model.Technology{}
	}
	return out
}

func matchSig(sig signature, headers map[string]string, cookies []string, body, gen string) (string, bool) {
	for _, c := range sig.Clues {
		if ev, ok := matchClue(c, headers, cookies, body, gen); ok {
			return ev, true
		}
	}
	return "", false
}

func matchClue(c clue, headers map[string]string, cookies []string, body, gen string) (string, bool) {
	need := strings.ToLower(c.Need)
	switch c.Kind {
	case "header":
		val, ok := headers[strings.ToLower(c.Name)]
		if !ok || val == "" && need != "*" {
			// presence-only still requires the key
			if need == "*" && ok {
				return "header " + c.Name, true
			}
			return "", false
		}
		if need == "*" {
			return "header " + c.Name, true
		}
		if strings.Contains(val, need) {
			return "header " + c.Name + " contains " + c.Need, true
		}
	case "cookie":
		for _, name := range cookies {
			if name == need {
				return "cookie " + name, true
			}
		}
	case "cookie-prefix":
		for _, name := range cookies {
			if strings.HasPrefix(name, need) {
				return "cookie " + name, true
			}
		}
	case "body":
		if need != "" && strings.Contains(body, need) {
			return "body contains " + c.Need, true
		}
	case "generator":
		if need != "" && strings.Contains(gen, need) {
			return "generator contains " + c.Need, true
		}
	}
	return "", false
}
