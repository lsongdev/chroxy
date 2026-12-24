package certificate

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/lsongdev/chroxy/boringfail"
	"github.com/lsongdev/chroxy/protocol"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Pair struct {
	Cert    string   `yaml:"cert"`
	Key     string   `yaml:"key"`
	Domains []string `yaml:"domains,omitempty"`
}

type Config struct {
	CA             *Pair  `yaml:"ca"`
	Sites          []Pair `yaml:"sites"`
	UpstreamCA     string `yaml:"upstream-ca"`
	AutoGenerate   bool   `yaml:"auto-generate"`
	BoringFail     bool   `yaml:"boringfail"`
	BoringFailMode string `yaml:"boringfail-mode"`
}

// Material separates serving certificates from upstream trust roots.
type Material struct {
	Authority    *Authority
	Sites        []tls.Certificate
	Roots        *x509.CertPool
	Public       []byte
	AutoGenerate bool
	SiteScopes   [][]string
	BoringFail   *BoringFail
}

func (c Config) InlineKeys() bool {
	if c.CA != nil && isPEM(c.CA.Key) {
		return true
	}
	for _, site := range c.Sites {
		if isPEM(site.Key) {
			return true
		}
	}
	return false
}

// Validate checks configuration-level conflicts before loading material.
func (c Config) Validate() error {
	if c.BoringFail {
		if _, err := boringfail.ParseMode(c.BoringFailMode); err != nil {
			return fmt.Errorf("certificate.boringfail-mode: %w", err)
		}
		if c.CA != nil || len(c.Sites) > 0 || c.AutoGenerate {
			return errors.New("certificate.boringfail is mutually exclusive with certificate.ca, certificate.sites, and certificate.auto-generate")
		}
	} else if strings.TrimSpace(c.BoringFailMode) != "" {
		return errors.New("certificate.boringfail-mode requires certificate.boringfail")
	}
	return nil
}

func CheckPrivateConfig(mode os.FileMode) error {
	if !private(mode) {
		return errors.New("config.yaml with inline private keys must not be accessible to group or others")
	}
	return nil
}

func Load(config Config, dataDir string) (Material, error) {
	m := Material{AutoGenerate: config.AutoGenerate}
	if err := config.Validate(); err != nil {
		return m, err
	}
	if len(config.Sites) > MaxHosts {
		return m, errors.New("too many site certificates")
	}
	if config.CA != nil {
		public, err := read(dataDir, config.CA.Cert, false)
		if err != nil {
			return m, fmt.Errorf("certificate.ca: %w", err)
		}
		if err := certificatePEM(public, 1); err != nil {
			return m, fmt.Errorf("certificate.ca: %w", err)
		}
		rootBlock, _ := pem.Decode(bytes.TrimSpace(public))
		root, err := x509.ParseCertificate(rootBlock.Bytes)
		if err != nil || !root.IsCA || !root.BasicConstraintsValid || root.KeyUsage&x509.KeyUsageCertSign == 0 || root.CheckSignatureFrom(root) != nil ||
			len(root.UnhandledCriticalExtensions) != 0 || !bytes.Equal(root.RawSubject, root.RawIssuer) ||
			time.Now().Before(root.NotBefore) || !time.Now().Before(root.NotAfter) {
			return m, errors.New("certificate.ca must be a valid self-signed root CA")
		}
		m.Public = public
		if config.CA.Key != "" {
			key, err := read(dataDir, config.CA.Key, true)
			if err != nil {
				return m, fmt.Errorf("certificate.ca: %w", err)
			}
			m.Authority, err = ParseAuthority(public, key)
			if err != nil {
				return m, fmt.Errorf("certificate.ca: %w", err)
			}
		}
	}
	for i, source := range config.Sites {
		public, key, err := source.read(dataDir)
		if err != nil {
			return m, fmt.Errorf("certificate.sites[%d]: %w", i, err)
		}
		pair, err := parseSite(public, key)
		if err != nil {
			return m, fmt.Errorf("certificate.sites[%d]: %w", i, err)
		}
		m.Sites = append(m.Sites, pair)
		domains := source.Domains
		if len(domains) == 0 {
			domains = append([]string{}, pair.Leaf.DNSNames...)
			for _, ip := range pair.Leaf.IPAddresses {
				domains = append(domains, ip.String())
			}
		}
		var scope []string
		for _, domain := range domains {
			pattern, err := protocol.HostPattern(domain, false)
			if err != nil || !covers(pair, pattern) {
				return m, fmt.Errorf("certificate.sites[%d]: domain not covered by certificate SAN", i)
			}
			scope = append(scope, pattern)
		}
		m.SiteScopes = append(m.SiteScopes, scope)
	}
	if config.UpstreamCA != "" {
		value, err := read(dataDir, config.UpstreamCA, false)
		if err != nil {
			return m, fmt.Errorf("certificate.upstream-ca: %w", err)
		}
		if err := certificatePEM(value, 32); err != nil {
			return m, fmt.Errorf("certificate.upstream-ca: %w", err)
		}
		m.Roots, err = x509.SystemCertPool()
		if err != nil {
			return m, err
		}
		if !m.Roots.AppendCertsFromPEM(value) {
			return m, errors.New("invalid upstream CA bundle")
		}
	}
	if config.AutoGenerate {
		if m.Authority == nil {
			if config.CA != nil {
				return m, errors.New("certificate.auto-generate requires the configured CA signing key")
			}
			authority, err := OpenDynamic(dataDir)
			if err != nil {
				return m, err
			}
			m.Authority = authority
		}
		m.Public = m.Authority.PublicPEM()
	}
	if config.BoringFail {
		mode, err := boringfail.ParseMode(config.BoringFailMode)
		if err != nil {
			return m, fmt.Errorf("certificate.boringfail-mode: %w", err)
		}
		m.BoringFail = NewBoringFail(mode)
	}
	return m, nil
}

func (p Pair) read(dataDir string) (public, key []byte, err error) {
	if strings.TrimSpace(p.Cert) == "" || strings.TrimSpace(p.Key) == "" {
		return nil, nil, errors.New("both cert and key are required")
	}
	public, err = read(dataDir, p.Cert, false)
	if err != nil {
		return nil, nil, err
	}
	key, err = read(dataDir, p.Key, true)
	return public, key, err
}

func isPEM(value string) bool {
	return strings.HasPrefix(strings.TrimSpace(value), "-----BEGIN ")
}

func read(dir, value string, secret bool) ([]byte, error) {
	const limit = 256 << 10
	if isPEM(value) {
		if len(value) > limit {
			return nil, errors.New("PEM exceeds the size limit")
		}
		return []byte(value), nil
	}
	path := strings.TrimSpace(value)
	if !filepath.IsAbs(path) {
		path = filepath.Join(dir, path)
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("PEM source must be a regular file within the size limit")
	}
	if secret && !private(info.Mode()) {
		return nil, errors.New("private key file must not be accessible to group or others")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if len(data) > limit {
		return nil, errors.New("PEM exceeds the size limit")
	}
	return data, err
}

func certificatePEM(data []byte, max int) error {
	count := 0
	for data = bytes.TrimSpace(data); len(data) > 0; data = bytes.TrimSpace(data) {
		if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) || count == max {
			return errors.New("expected only PEM certificate blocks")
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" {
			return errors.New("invalid PEM certificate")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return err
		}
		data = rest
		count++
	}
	if count == 0 {
		return errors.New("certificate source is empty")
	}
	return nil
}

func parseSite(certPEM, keyPEM []byte) (tls.Certificate, error) {
	if err := certificatePEM(certPEM, 8); err != nil {
		return tls.Certificate{}, err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return pair, fmt.Errorf("site certificate/key pair: %w", err)
	}
	now := time.Now()
	var child *x509.Certificate
	for i, der := range pair.Certificate {
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			return pair, err
		}
		if now.Before(parsed.NotBefore) || !now.Before(parsed.NotAfter) || len(parsed.UnhandledCriticalExtensions) != 0 {
			return pair, errors.New("site certificate chain invalid or outside its validity period")
		}
		if i == 0 {
			pair.Leaf = parsed
		} else if child.CheckSignatureFrom(parsed) != nil {
			return pair, errors.New("site certificate chain must be ordered and correctly signed")
		}
		child = parsed
	}
	leaf := pair.Leaf
	if leaf.IsCA || (len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0) {
		return pair, errors.New("a site certificate must be a leaf with a DNS or IP SAN")
	}
	for _, name := range leaf.DNSNames {
		if _, err := protocol.HostPattern(name, false); err != nil {
			return pair, errors.New("site certificate contains an invalid DNS SAN")
		}
		if _, err := netip.ParseAddr(name); err == nil {
			return pair, errors.New("numeric site addresses must use an IP SAN")
		}
	}
	if len(leaf.ExtKeyUsage) > 0 || len(leaf.UnknownExtKeyUsage) > 0 {
		for _, use := range leaf.ExtKeyUsage {
			if use == x509.ExtKeyUsageAny || use == x509.ExtKeyUsageServerAuth {
				return pair, nil
			}
		}
		return pair, errors.New("site certificate is not valid for TLS server authentication")
	}
	return pair, nil
}
