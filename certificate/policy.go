package certificate

import (
	"crypto/tls"
	"errors"
	"github.com/lsongdev/chroxy/protocol"
	"strings"
	"time"
)

// Lookup returns matching configured material first. Automatic signing is a
// provider capability; the caller must decide whether to request certificates.
func (m Material) Lookup(host string) (*tls.Certificate, error) {
	if m.BoringFail != nil {
		return m.BoringFail.Lookup(host)
	}
	normalized, err := protocol.HostPattern(host, false)
	if err != nil || strings.Contains(normalized, "*") {
		return nil, nil
	}
	for i, pair := range m.Sites {
		if covers(pair, normalized) && i < len(m.SiteScopes) && protocol.MatchHost(m.SiteScopes[i], normalized) {
			now := time.Now()
			if now.Before(pair.Leaf.NotBefore) || !now.Before(pair.Leaf.NotAfter) {
				return nil, errors.New("configured site certificate expired")
			}
			return &pair, nil
		}
	}
	if m.AutoGenerate && m.Authority != nil {
		return m.Authority.Leaf(normalized)
	}
	return nil, nil
}
func covers(pair tls.Certificate, pattern string) bool {
	if strings.HasPrefix(pattern, "*.") {
		for _, name := range pair.Leaf.DNSNames {
			if protocol.NormalizeHost(name) == pattern {
				return true
			}
		}
		return false
	}
	return pair.Leaf.VerifyHostname(pattern) == nil
}
