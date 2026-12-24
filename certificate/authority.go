// Package certificate manages a local certificate authority for explicitly scoped debugging.
package certificate

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

const MaxHosts = 32

type Authority struct {
	root    *x509.Certificate
	key     crypto.Signer
	public  []byte
	mu      sync.Mutex
	leaves  map[string]cachedLeaf
	dynamic bool
}

type cachedLeaf struct {
	cert *tls.Certificate
	used time.Time
}

// Open loads or creates an instance CA for exact, already validated hosts.
func Open(dataDir string, hosts []string) (*Authority, error) {
	cached := make(map[string]cachedLeaf)
	for _, host := range hosts {
		cached[host] = cachedLeaf{}
	}
	if len(cached) == 0 || len(cached) > MaxHosts {
		return nil, errors.New("invalid number of HTTPS debug hosts")
	}
	return open(dataDir, "tls-debug", cached, false)
}

// OpenDynamic bounds the dynamic leaf cache. Callers must validate every
// hostname against the configured decrypt scope.
func OpenDynamic(dataDir string) (*Authority, error) {
	return open(dataDir, "tls-debug", make(map[string]cachedLeaf), true)
}

func open(dataDir, subdir string, cached map[string]cachedLeaf, dynamic bool) (*Authority, error) {
	for _, dir := range []string{dataDir, filepath.Join(dataDir, subdir)} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
		info, err := os.Lstat(dir)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() || !private(info.Mode()) {
			return nil, errors.New("HTTPS debug directories must be private directories")
		}
	}
	path := filepath.Join(dataDir, subdir, "authority.pem")
	pair, err := load(path)
	if errors.Is(err, os.ErrNotExist) {
		name := "Chroxy Local Debug CA"
		if dynamic {
			name = "Chroxy Local HTTPS Test CA"
		}
		if err := create(path, name); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		pair, err = load(path)
	}
	if err != nil {
		return nil, fmt.Errorf("load HTTPS debug authority: %w", err)
	}
	return newAuthority(pair, cached, dynamic)
}

// ParseAuthority loads an explicitly supplied root and its signing key.
func ParseAuthority(certPEM, keyPEM []byte) (*Authority, error) {
	if err := certificatePEM(certPEM, 1); err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("CA certificate/key pair: %w", err)
	}
	return newAuthority(pair, make(map[string]cachedLeaf), true)
}

func newAuthority(pair tls.Certificate, cached map[string]cachedLeaf, dynamic bool) (*Authority, error) {
	if len(pair.Certificate) != 1 {
		return nil, errors.New("HTTPS debug CA must contain one root certificate")
	}
	root, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	signingKey, ok := pair.PrivateKey.(crypto.Signer)
	now := time.Now()
	if !ok || !root.BasicConstraintsValid || !root.IsCA ||
		root.KeyUsage&x509.KeyUsageCertSign == 0 || root.CheckSignatureFrom(root) != nil ||
		!bytes.Equal(root.RawSubject, root.RawIssuer) ||
		now.Before(root.NotBefore) || !now.Before(root.NotAfter) ||
		len(root.UnhandledCriticalExtensions) != 0 {
		return nil, errors.New("invalid HTTPS debug root CA or validity period")
	}
	return &Authority{
		root: root, key: signingKey, leaves: cached, dynamic: dynamic,
		public: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}),
	}, nil
}

func private(mode os.FileMode) bool {
	// On Windows use a private per-user data directory with inherited ACLs.
	return runtime.GOOS == "windows" || mode.Perm()&0077 == 0
}

func load(path string) (tls.Certificate, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return tls.Certificate{}, err
	}
	if !info.Mode().IsRegular() || !private(info.Mode()) || info.Size() > 32<<10 {
		return tls.Certificate{}, errors.New("authority file must be private and regular")
	}
	f, err := os.Open(path)
	if err != nil {
		return tls.Certificate{}, err
	}
	defer f.Close()
	bundle, err := io.ReadAll(io.LimitReader(f, 32<<10))
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(bundle, bundle)
}

func create(path, name string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	root, err := certificate(name, time.Now().AddDate(1, 0, 0))
	if err != nil {
		return err
	}
	root.IsCA, root.BasicConstraintsValid, root.MaxPathLenZero = true, true, true
	root.KeyUsage = x509.KeyUsageCertSign
	der, err := x509.CreateCertificate(rand.Reader, root, root, &key.PublicKey, key)
	if err != nil {
		return err
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	bundle := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})...)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(bundle)
	err = errors.Join(writeErr, f.Sync(), f.Close())
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

func certificate(name string, expiry time.Time) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	serial.Add(serial, big.NewInt(1))
	return &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: expiry,
	}, nil
}

func (a *Authority) PublicPEM() []byte {
	return bytes.Clone(a.public)
}

func (a *Authority) Leaf(host string) (*tls.Certificate, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	entry, allowed := a.leaves[host]
	if !allowed && !a.dynamic {
		return nil, errors.New("host is outside the HTTPS debug scope")
	}
	if entry.cert != nil && time.Now().Add(time.Minute).Before(entry.cert.Leaf.NotAfter) {
		entry.used = time.Now()
		a.leaves[host] = entry
		return entry.cert, nil
	}
	expiry := time.Now().Add(24 * time.Hour)
	if a.root.NotAfter.Before(expiry) {
		expiry = a.root.NotAfter
	}
	if !time.Now().Before(expiry) {
		return nil, errors.New("HTTPS debug authority expired")
	}
	tmpl, err := certificate(host, expiry)
	if err != nil {
		return nil, err
	}
	tmpl.KeyUsage, tmpl.ExtKeyUsage = x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.root, &key.PublicKey, a.key)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(a.root)
	if _, err := parsed.Verify(x509.VerifyOptions{Roots: roots, DNSName: host}); err != nil {
		return nil, fmt.Errorf("debug root does not permit a server certificate for this host: %w", err)
	}
	leaf := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}
	if a.dynamic && !allowed && len(a.leaves) >= MaxHosts {
		var oldest string
		for name, existing := range a.leaves {
			if oldest == "" || existing.used.Before(a.leaves[oldest].used) {
				oldest = name
			}
		}
		delete(a.leaves, oldest)
	}
	a.leaves[host] = cachedLeaf{cert: leaf, used: time.Now()}
	return leaf, nil
}
