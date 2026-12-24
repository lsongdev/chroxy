package inspection

import (
	"crypto/tls"
	"errors"
	"github.com/lsongdev/chroxy/protocol"
	"strings"
)

type CertificateProvider interface {
	Lookup(host string) (*tls.Certificate, error)
}

// TargetProvider is an optional extension for providers that need the full
// connection target (host and port), such as the malformed-leaf experiment
// provider that fetches and caches the origin's genuine chain itself.
type TargetProvider interface {
	CertificateProvider
	LookupTarget(host, port string) (*tls.Certificate, error)
}

// HandshakeReporter is an optional extension for providers that track client
// TLS handshake outcomes, for example to bypass hosts that reject MITM.
type HandshakeReporter interface {
	ReportHandshakeSuccess(host, port string)
	ReportHandshakeFailure(host, port string, err error)
}

// Decryption owns the independent policy; the certificate provider knows
// nothing about which traffic was selected for inspection.
type Decryption struct {
	provider CertificateProvider
	domains  []string
}

func NewDecryption(provider CertificateProvider, domains []string) (*Decryption, error) {
	if len(domains) > 32 {
		return nil, errors.New("too many inspection.decrypt domains")
	}
	p := &Decryption{provider: provider}
	for _, d := range domains {
		pattern, err := protocol.HostPattern(d, true)
		if err != nil {
			return nil, err
		}
		p.domains = append(p.domains, pattern)
	}
	return p, nil
}

// Matches checks only the configured scope; it never asks for a certificate.
func (p *Decryption) Matches(host string) bool {
	if p == nil || p.provider == nil {
		return false
	}
	normalized, err := protocol.HostPattern(host, false)
	return err == nil && !strings.Contains(normalized, "*") && protocol.MatchHost(p.domains, normalized)
}
func (p *Decryption) Select(host string) (*tls.Certificate, error) {
	if !p.Matches(host) {
		return nil, nil
	}
	return p.provider.Lookup(protocol.NormalizeHost(host))
}

// NeedsTarget reports whether the configured provider needs the target port
// and handles origin chain acquisition itself.
func (p *Decryption) NeedsTarget() bool {
	if p == nil {
		return false
	}
	_, ok := p.provider.(TargetProvider)
	return ok
}

// SelectTarget uses the provider's target-aware extension when available.
func (p *Decryption) SelectTarget(host, port string) (*tls.Certificate, error) {
	if !p.Matches(host) {
		return nil, nil
	}
	normalized := protocol.NormalizeHost(host)
	if provider, ok := p.provider.(TargetProvider); ok {
		return provider.LookupTarget(normalized, port)
	}
	return p.provider.Lookup(normalized)
}

// ReportHandshakeSuccess forwards accepted MITM handshakes to a reporter-aware provider.
func (p *Decryption) ReportHandshakeSuccess(host, port string) {
	if p == nil {
		return
	}
	if reporter, ok := p.provider.(HandshakeReporter); ok {
		reporter.ReportHandshakeSuccess(protocol.NormalizeHost(host), port)
	}
}

// ReportHandshakeFailure forwards rejected MITM handshakes to a reporter-aware provider.
func (p *Decryption) ReportHandshakeFailure(host, port string, err error) {
	if p == nil {
		return
	}
	if reporter, ok := p.provider.(HandshakeReporter); ok {
		reporter.ReportHandshakeFailure(protocol.NormalizeHost(host), port, err)
	}
}
