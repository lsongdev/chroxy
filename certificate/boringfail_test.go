package certificate

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lsongdev/chroxy/boringfail"
)

func testOriginCertificate(t *testing.T, host string) (tls.Certificate, [][]byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, [][]byte{der}
}

func testOriginChain(t *testing.T) [][]byte {
	t.Helper()
	_, chain := testOriginCertificate(t, "fixture.invalid")
	return chain
}

func startTestOrigin(t *testing.T, cert tls.Certificate) (string, *atomic.Int32) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var handshakes atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				tlsConn := conn.(*tls.Conn)
				if err := tlsConn.Handshake(); err == nil {
					handshakes.Add(1)
				}
			}()
		}
	}()
	return ln.Addr().String(), &handshakes
}

func waitUntil(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("condition was not met before timeout")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func outerFieldCount(t *testing.T, der []byte) int {
	t.Helper()
	var outer asn1.RawValue
	rest, err := asn1.Unmarshal(der, &outer)
	if err != nil || len(rest) != 0 || outer.Class != 0 || outer.Tag != 16 || !outer.IsCompound {
		t.Fatal("malformed leaf is not a structurally valid outer SEQUENCE")
	}
	fields := 0
	for rest = outer.Bytes; len(rest) > 0; fields++ {
		var field asn1.RawValue
		if rest, err = asn1.Unmarshal(rest, &field); err != nil {
			t.Fatal(err)
		}
	}
	return fields
}

func TestBoringFailLookupWithChain(t *testing.T) {
	provider := NewBoringFail(boringfail.ModeValidity)
	chain := testOriginChain(t)
	first, err := provider.LookupWithChain("Fixture.Invalid.", chain)
	if err != nil || first == nil {
		t.Fatal(err)
	}
	if len(first.Certificate) != 2 {
		t.Fatalf("expected malformed leaf plus genuine chain, got %d certificates", len(first.Certificate))
	}
	if _, err := x509.ParseCertificate(first.Certificate[0]); err == nil {
		t.Fatal("malformed leaf was parsed by the strict X.509 parser")
	}
	if !bytes.Contains(first.Certificate[0], []byte("XXXXXXXX")) {
		t.Fatal("validity times were not corrupted")
	}
	if fields := outerFieldCount(t, first.Certificate[0]); fields != 3 {
		t.Fatalf("validity-mode leaf should keep three Certificate fields, got %d", fields)
	}
	if !bytes.Equal(first.Certificate[1], chain[0]) {
		t.Fatal("genuine chain is not preserved at index 1")
	}
	if first.Leaf == nil || first.Leaf.VerifyHostname("fixture.invalid") != nil {
		t.Fatal("leaf template does not match host")
	}
	key, ok := first.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || !key.PublicKey.Equal(first.Leaf.PublicKey) {
		t.Fatal("attacker private key does not match malformed leaf public key")
	}
	again, err := provider.LookupWithChain("fixture.invalid", chain)
	if err != nil || again == nil || !bytes.Equal(again.Certificate[0], first.Certificate[0]) {
		t.Fatal("malformed leaf was not reused for the same host")
	}
	ip, err := provider.LookupWithChain("127.0.0.1", chain)
	if err != nil || ip == nil || ip.Leaf.VerifyHostname("127.0.0.1") != nil {
		t.Fatal("IP host certificate is invalid")
	}
	if _, err := provider.LookupWithChain("fixture.invalid", nil); err == nil {
		t.Fatal("empty genuine chain was accepted")
	}
	if cert, err := provider.LookupWithChain("*.fixture.invalid", chain); cert != nil || err != nil {
		t.Fatal("wildcard host must not receive a certificate")
	}
}

func TestBoringFailModes(t *testing.T) {
	chain := testOriginChain(t)
	validity := NewBoringFail(boringfail.ModeValidity)
	cert, err := validity.LookupWithChain("fixture.invalid", chain)
	if err != nil {
		t.Fatal(err)
	}
	if fields := outerFieldCount(t, cert.Certificate[0]); fields != 3 {
		t.Fatalf("validity mode fields = %d, want 3", fields)
	}
	tbs := NewBoringFail(boringfail.ModeTBSOnly)
	cert, err = tbs.LookupWithChain("fixture.invalid", chain)
	if err != nil {
		t.Fatal(err)
	}
	if fields := outerFieldCount(t, cert.Certificate[0]); fields != 1 {
		t.Fatalf("tbs-only mode fields = %d, want 1", fields)
	}
	if _, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
		t.Fatal("tbs-only leaf was parsed by the strict X.509 parser")
	}
}

func TestBoringFailLookupTargetCachesChainAndUsesDialer(t *testing.T) {
	originCert, chain := testOriginCertificate(t, "fixture.invalid")
	originAddr, handshakes := startTestOrigin(t, originCert)
	provider := NewBoringFail(boringfail.ModeValidity)
	var dialed []string
	provider.SetDialer(func(ctx context.Context, network, address string) (net.Conn, error) {
		dialed = append(dialed, address)
		var d net.Dialer
		return d.DialContext(ctx, network, originAddr)
	})
	first, err := provider.LookupTarget("Fixture.Invalid.", "8443")
	if err != nil || first == nil {
		t.Fatal(err)
	}
	if len(dialed) != 1 || dialed[0] != "fixture.invalid:8443" {
		t.Fatalf("dialer received %v, want fixture.invalid:8443", dialed)
	}
	if !bytes.Equal(first.Certificate[1], chain[0]) {
		t.Fatal("genuine chain differs from origin")
	}
	waitUntil(t, func() bool { return handshakes.Load() == 1 })
	second, err := provider.LookupTarget("fixture.invalid", "8443")
	if err != nil || second == nil {
		t.Fatal(err)
	}
	if len(dialed) != 1 || handshakes.Load() != 1 {
		t.Fatalf("same host:port was not cached: dials=%d handshakes=%d", len(dialed), handshakes.Load())
	}
	if _, err := provider.LookupTarget("fixture.invalid", "443"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return handshakes.Load() == 2 })
	if len(dialed) != 2 || dialed[1] != "fixture.invalid:443" {
		t.Fatalf("port was not part of chain cache key: dials=%v", dialed)
	}
}

func TestBoringFailIPv6Target(t *testing.T) {
	originCert, _ := testOriginCertificate(t, "::1")
	originAddr, _ := startTestOrigin(t, originCert)
	provider := NewBoringFail(boringfail.ModeValidity)
	var dialed string
	provider.SetDialer(func(ctx context.Context, network, address string) (net.Conn, error) {
		dialed = address
		var d net.Dialer
		return d.DialContext(ctx, network, originAddr)
	})
	cert, err := provider.LookupTarget("::1", "443")
	if err != nil || cert == nil {
		t.Fatal(err)
	}
	if dialed != "[::1]:443" {
		t.Fatalf("dialed %q, want [::1]:443", dialed)
	}
	if cert.Leaf.VerifyHostname("::1") != nil {
		t.Fatal("IPv6 host certificate is invalid")
	}
}

func TestBoringFailNegativeChainCache(t *testing.T) {
	provider := NewBoringFail(boringfail.ModeValidity)
	var dials atomic.Int32
	provider.SetDialer(func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("dial failed")
	})
	for range 2 {
		if _, err := provider.LookupTarget("fixture.invalid", "443"); err == nil {
			t.Fatal("expected chain fetch error")
		}
	}
	if dials.Load() != 1 {
		t.Fatalf("negative cache did not suppress retries: dials=%d", dials.Load())
	}
	provider.chainMu.Lock()
	provider.negativeTTL = 0
	provider.chainMu.Unlock()
	if _, err := provider.LookupTarget("fixture.invalid", "443"); err == nil {
		t.Fatal("expected chain fetch error")
	}
	if dials.Load() != 2 {
		t.Fatalf("expired negative cache did not retry: dials=%d", dials.Load())
	}
}

func TestBoringFailConcurrentLookupTarget(t *testing.T) {
	originCert, _ := testOriginCertificate(t, "fixture.invalid")
	originAddr, handshakes := startTestOrigin(t, originCert)
	provider := NewBoringFail(boringfail.ModeTBSOnly)
	var dials atomic.Int32
	start := make(chan struct{})
	provider.SetDialer(func(ctx context.Context, network, address string) (net.Conn, error) {
		dials.Add(1)
		<-start
		var d net.Dialer
		return d.DialContext(ctx, network, originAddr)
	})
	const n = 8
	certs := make([]*tls.Certificate, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	wg.Add(n)
	for i := range n {
		go func(i int) {
			defer wg.Done()
			certs[i], errs[i] = provider.LookupTarget("fixture.invalid", "443")
		}(i)
	}
	time.Sleep(50 * time.Millisecond)
	close(start)
	wg.Wait()
	for i := range n {
		if errs[i] != nil || certs[i] == nil {
			t.Fatalf("lookup %d failed: %v", i, errs[i])
		}
		if !bytes.Equal(certs[i].Certificate[0], certs[0].Certificate[0]) {
			t.Fatal("concurrent lookups built different leaves")
		}
	}
	waitUntil(t, func() bool { return handshakes.Load() == 1 })
	if dials.Load() != 1 || handshakes.Load() != 1 {
		t.Fatalf("singleflight/cache failed: dials=%d handshakes=%d", dials.Load(), handshakes.Load())
	}
}

func TestBoringFailBypassState(t *testing.T) {
	p := NewBoringFail(boringfail.ModeValidity)
	p.markMITMWorked("edith.xiaohongshu.com", "443")
	if p.recordTLSRejection("edith.xiaohongshu.com", "443", true) {
		t.Fatal("should not bypass on 1st rejection after working")
	}
	if p.recordTLSRejection("edith.xiaohongshu.com", "443", true) {
		t.Fatal("should not bypass on 2nd rejection after working")
	}
	if !p.recordTLSRejection("edith.xiaohongshu.com", "443", true) {
		t.Fatal("should auto-bypass on 3rd hard rejection")
	}
	if !p.shouldBypass("edith.xiaohongshu.com", "443") {
		t.Fatal("expected host to be bypassed")
	}
	p.markMITMWorked("edith.xiaohongshu.com", "443")
	if !p.shouldBypass("edith.xiaohongshu.com", "443") {
		t.Fatal("markMITMWorked must not clear active bypass")
	}
	never := NewBoringFail(boringfail.ModeValidity)
	if !never.recordTLSRejection("new.invalid", "443", false) {
		t.Fatal("never-worked host should bypass on rejection")
	}
	if !never.shouldBypass("new.invalid", "443") {
		t.Fatal("never-worked host was not bypassed")
	}
	report := NewBoringFail(boringfail.ModeValidity)
	report.ReportHandshakeSuccess("fixture.invalid", "8443")
	report.ReportHandshakeFailure("fixture.invalid", "8443", errors.New("remote error: tls: bad certificate"))
	if report.recordTLSRejection("fixture.invalid", "8443", true) {
		t.Fatal("bypass occurred before threshold")
	}
	if !report.recordTLSRejection("fixture.invalid", "8443", true) {
		t.Fatal("threshold rejection did not bypass")
	}
}

func TestBoringFailBypassedHostSkipsChainFetch(t *testing.T) {
	provider := NewBoringFail(boringfail.ModeValidity)
	var dials atomic.Int32
	provider.SetDialer(func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("should not dial")
	})
	provider.ReportHandshakeFailure("fixture.invalid", "443", errors.New("bad certificate"))
	cert, err := provider.LookupTarget("fixture.invalid", "443")
	if err != nil || cert != nil || dials.Load() != 0 {
		t.Fatalf("bypassed host was not passed through: cert=%v err=%v dials=%d", cert, err, dials.Load())
	}
}

func TestBoringFailTLSServerSendsMalformedLeaf(t *testing.T) {
	provider := NewBoringFail(boringfail.ModeValidity)
	chain := testOriginChain(t)
	cert, err := provider.LookupWithChain("fixture.invalid", chain)
	if err != nil {
		t.Fatal(err)
	}
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()
	deadline := time.Now().Add(5 * time.Second)
	_ = serverConn.SetDeadline(deadline)
	_ = clientConn.SetDeadline(deadline)
	done := make(chan struct{})
	go func() {
		defer close(done)
		server := tls.Server(serverConn, &tls.Config{
			Certificates: []tls.Certificate{*cert},
			MinVersion:   tls.VersionTLS12,
		})
		_ = server.Handshake()
	}()
	client := tls.Client(clientConn, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "fixture.invalid",
		MinVersion:         tls.VersionTLS12,
	})
	err = client.Handshake()
	if err == nil || !strings.Contains(err.Error(), "failed to parse certificate") {
		t.Fatalf("expected strict client to reject malformed leaf, got %v", err)
	}
	_ = clientConn.Close()
	_ = serverConn.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("TLS server handshake did not finish")
	}
}

func TestBoringFailConfigModesAndConflicts(t *testing.T) {
	for _, tc := range []struct {
		mode boringfail.Mode
		text string
	}{
		{boringfail.ModeValidity, ""},
		{boringfail.ModeValidity, "validity"},
		{boringfail.ModeTBSOnly, "tbs-only"},
	} {
		material, err := Load(Config{BoringFail: true, BoringFailMode: tc.text}, t.TempDir())
		if err != nil || material.BoringFail == nil || material.BoringFail.Mode() != tc.mode {
			t.Fatalf("mode %q: %v, %v", tc.text, material.BoringFail, err)
		}
	}
	if _, err := Load(Config{BoringFail: true, BoringFailMode: "bogus"}, t.TempDir()); err == nil {
		t.Fatal("invalid boringfail mode accepted")
	}
	if _, err := Load(Config{BoringFailMode: "validity"}, t.TempDir()); err == nil {
		t.Fatal("boringfail-mode without boringfail accepted")
	}
	cases := []Config{
		{BoringFail: true, CA: &Pair{}},
		{BoringFail: true, Sites: []Pair{{}}},
		{BoringFail: true, AutoGenerate: true},
	}
	for _, config := range cases {
		if _, err := Load(config, t.TempDir()); err == nil || !strings.Contains(err.Error(), "boringfail") {
			t.Fatalf("expected boringfail conflict error, got %v", err)
		}
	}
}
