package inspection

import (
	"crypto/tls"
	"testing"
)

type testProvider struct{ calls []string }

func (p *testProvider) Lookup(host string) (*tls.Certificate, error) {
	p.calls = append(p.calls, host)
	return &tls.Certificate{}, nil
}
func TestDecryptionPolicyBeforeCertificateLookup(t *testing.T) {
	provider := new(testProvider)
	p, err := NewDecryption(provider, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cert, err := p.Select("fixture.invalid"); cert != nil || err != nil || len(provider.calls) > 0 {
		t.Fatal("empty inspection policy must not request a certificate")
	}
	p, err = NewDecryption(provider, []string{"*.fixture.invalid", "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"fixture.invalid", "sub.deep.fixture.invalid", "other.invalid"} {
		if c, e := p.Select(name); c != nil || e != nil {
			t.Fatal("unmatched host was inspected")
		}
	}
	if c, e := p.Select("LOCALHOST"); c == nil || e != nil || len(provider.calls) != 1 || provider.calls[0] != "localhost" {
		t.Fatal("exact scope not honored")
	}
	p, err = NewDecryption(provider, []string{"*"})
	if err != nil {
		t.Fatal(err)
	}
	if c, e := p.Select("fixture.invalid"); c == nil || e != nil {
		t.Fatal("explicit wildcard scope not honored")
	}
	if c, e := p.Select("invalid/host"); c != nil || e != nil {
		t.Fatal("invalid authority must not request certificates")
	}
}

type targetProvider struct {
	testProvider
	targets     []string
	successes   []string
	failures    []string
	failureSeen error
}

func (p *targetProvider) LookupTarget(host, port string) (*tls.Certificate, error) {
	p.targets = append(p.targets, host+":"+port)
	return &tls.Certificate{}, nil
}

func (p *targetProvider) ReportHandshakeSuccess(host, port string) {
	p.successes = append(p.successes, host+":"+port)
}

func (p *targetProvider) ReportHandshakeFailure(host, port string, err error) {
	p.failures = append(p.failures, host+":"+port)
	p.failureSeen = err
}

func TestDecryptionTargetProvider(t *testing.T) {
	provider := new(targetProvider)
	p, err := NewDecryption(provider, []string{"*.fixture.invalid"})
	if err != nil {
		t.Fatal(err)
	}
	if !p.NeedsTarget() {
		t.Fatal("target provider was not detected")
	}
	if c, e := p.SelectTarget("sub.fixture.invalid", "8443"); c == nil || e != nil || len(provider.targets) != 1 || provider.targets[0] != "sub.fixture.invalid:8443" {
		t.Fatal("target provider was not used for a matched host")
	}
	if c, e := p.SelectTarget("other.invalid", "8443"); c != nil || e != nil || len(provider.targets) != 1 {
		t.Fatal("unmatched host reached the target provider")
	}
	p.ReportHandshakeSuccess("sub.fixture.invalid", "8443")
	if len(provider.successes) != 1 || provider.successes[0] != "sub.fixture.invalid:8443" {
		t.Fatal("handshake success was not forwarded")
	}
	sentinel := tls.AlertError(40)
	p.ReportHandshakeFailure("sub.fixture.invalid", "8443", sentinel)
	if len(provider.failures) != 1 || provider.failures[0] != "sub.fixture.invalid:8443" || provider.failureSeen != sentinel {
		t.Fatal("handshake failure was not forwarded")
	}
	ordinary := new(testProvider)
	p, err = NewDecryption(ordinary, []string{"fixture.invalid"})
	if err != nil {
		t.Fatal(err)
	}
	if p.NeedsTarget() {
		t.Fatal("ordinary provider reported needing a target")
	}
	if c, e := p.SelectTarget("fixture.invalid", "443"); c == nil || e != nil || len(ordinary.calls) != 1 {
		t.Fatal("ordinary provider lookup through SelectTarget failed")
	}
	p.ReportHandshakeSuccess("fixture.invalid", "443")
	p.ReportHandshakeFailure("fixture.invalid", "443", tls.AlertError(40))
}
