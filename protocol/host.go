package protocol

import (
	"errors"
	"net/netip"
	"strings"
)

func MatchHost(patterns []string, host string) bool {
	for _, pattern := range patterns {
		if pattern == host || pattern == "*" {
			return true
		}
		if strings.HasPrefix(pattern, "*.") {
			label, ok := strings.CutSuffix(host, pattern[1:])
			if ok && label != "" && !strings.Contains(label, ".") {
				return true
			}
		}
	}
	return false
}

func NormalizeHost(host string) string {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().String()
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

func HostPattern(value string, all bool) (string, error) {
	host := NormalizeHost(strings.TrimSpace(value))
	if host == "*" {
		if all {
			return host, nil
		}
		return "", errors.New("all-host wildcard is only valid in explicit inspection scope")
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" {
		return host, nil
	}
	domain := strings.TrimPrefix(host, "*.")
	if domain != host && !strings.Contains(domain, ".") {
		return "", errors.New("wildcard HTTPS scope requires a DNS suffix with at least two labels")
	}
	if len(domain) > 253 {
		return "", errors.New("HTTPS scope name is too long")
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid label in HTTPS scope")
		}
		for _, c := range label {
			if c != '-' && (c < '0' || c > '9') && (c < 'a' || c > 'z') {
				return "", errors.New("HTTPS scope requires an exact DNS name, IP, or leftmost DNS wildcard")
			}
		}
	}
	return host, nil
}
