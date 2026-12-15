package subdomain

import "strings"

// Match reports whether a name's answers are explained by a wildcard.
func Match(ips []string, cname string, wildcardIPs []string, wildcardCNAME string) bool {
	cname = strings.ToLower(strings.TrimSuffix(cname, "."))
	wildcardCNAME = strings.ToLower(strings.TrimSuffix(wildcardCNAME, "."))
	if wildcardCNAME != "" && cname != "" && cname == wildcardCNAME && len(ips) == 0 {
		return true
	}
	if len(wildcardIPs) == 0 || len(ips) == 0 {
		return false
	}
	set := map[string]struct{}{}
	for _, ip := range wildcardIPs {
		set[ip] = struct{}{}
	}
	for _, ip := range ips {
		if _, ok := set[ip]; !ok {
			return false
		}
	}
	return true
}
