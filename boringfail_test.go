package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lsongdev/chroxy/certificate"
)

func TestBoringFailServesMalformedLeafChain(t *testing.T) {
	root, err := certificate.Open(filepath.Join(t.TempDir(), "origin-ca"), []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := root.Leaf("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "origin")
	}))
	origin.TLS = &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}
	origin.StartTLS()
	defer origin.Close()

	c := typedFrom(t, `inbound: [{name: http, type: http, listen: "127.0.0.1:0"}]
outbound: {type: direct}
web: {listen: "off"}
certificate:
  boringfail: true
  upstream-ca: origin.pem
inspection:
  decrypt: ["127.0.0.1"]
storage: {enabled: false}
`)
	if err := os.WriteFile(filepath.Join(c.dataDir, "origin.pem"), root.PublicPEM(), 0600); err != nil {
		t.Fatal(err)
	}
	svc := bootConfig(t, c)
	client := throughProxy(t, svc["http"], &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"http/1.1"},
		},
	})
	res, err := client.Get(origin.URL)
	if err == nil {
		res.Body.Close()
		t.Fatal("strict TLS client unexpectedly accepted the malformed leaf")
	}
	if !strings.Contains(err.Error(), "failed to parse certificate") {
		t.Fatalf("expected malformed certificate parse failure, got %v", err)
	}
}

func TestBoringFailFallsBackToPassthroughWhenChainFetchFails(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var connections, used atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			go func() {
				defer conn.Close()
				buf := make([]byte, 4096)
				first := true
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						if first {
							used.Add(1)
							first = false
						}
						if _, werr := conn.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()

	c := typedFrom(t, `inbound: [{name: http, type: http, listen: "127.0.0.1:0"}]
outbound: {type: direct}
web: {listen: "off"}
certificate:
  boringfail: true
inspection:
  decrypt: ["127.0.0.1"]
storage: {enabled: false}
`)
	svc := bootConfig(t, c)
	client := throughProxy(t, svc["http"], &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"http/1.1"},
		},
	})
	res, err := client.Get("https://" + listener.Addr().String() + "/")
	if err == nil {
		res.Body.Close()
		t.Fatal("echo-only origin unexpectedly completed TLS")
	}
	waitFor(t, func() bool { return used.Load() >= 2 })
	if connections.Load() < 2 {
		t.Fatalf("expected two upstream connections, got %d", connections.Load())
	}
}

func TestBoringFailAutoBypassesRejectedHost(t *testing.T) {
	root, err := certificate.Open(filepath.Join(t.TempDir(), "origin-ca"), []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := root.Leaf("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	var originRequests atomic.Int32
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		originRequests.Add(1)
		fmt.Fprint(w, "origin")
	}))
	origin.TLS = &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}
	origin.StartTLS()
	defer origin.Close()

	c := typedFrom(t, `inbound: [{name: http, type: http, listen: "127.0.0.1:0"}]
outbound: {type: direct}
web: {listen: "off"}
certificate:
  boringfail: true
  upstream-ca: origin.pem
inspection:
  decrypt: ["127.0.0.1"]
storage: {enabled: false}
`)
	if err := os.WriteFile(filepath.Join(c.dataDir, "origin.pem"), root.PublicPEM(), 0600); err != nil {
		t.Fatal(err)
	}
	svc := bootConfig(t, c)
	strict := throughProxy(t, svc["http"], &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"http/1.1"},
		},
	})
	res, err := strict.Get(origin.URL)
	if err == nil {
		res.Body.Close()
		t.Fatal("strict TLS client unexpectedly accepted the malformed leaf")
	}
	if !strings.Contains(err.Error(), "failed to parse certificate") {
		t.Fatalf("expected malformed certificate parse failure, got %v", err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(root.PublicPEM()) {
		t.Fatal("invalid origin root")
	}
	trusted := throughProxy(t, svc["http"], &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    pool,
			NextProtos: []string{"http/1.1"},
		},
	})
	deadline := time.Now().Add(3 * time.Second)
	var lastErr error
	for {
		res, err := trusted.Get(origin.URL)
		if err == nil {
			body, readErr := io.ReadAll(res.Body)
			res.Body.Close()
			if readErr == nil && res.StatusCode == http.StatusOK && string(body) == "origin" {
				break
			}
			lastErr = readErr
		} else {
			lastErr = err
		}
		if time.Now().After(deadline) {
			t.Fatalf("host was not switched to passthrough: %v", lastErr)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if originRequests.Load() != 1 {
		t.Fatalf("unexpected origin requests: %d", originRequests.Load())
	}
}

func TestBoringFailSkipsMITMOnSNIMismatch(t *testing.T) {
	root, err := certificate.Open(filepath.Join(t.TempDir(), "origin-ca"), []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := root.Leaf("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "passthrough")
	}))
	origin.TLS = &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}
	origin.StartTLS()
	defer origin.Close()

	c := typedFrom(t, `inbound: [{name: http, type: http, listen: "127.0.0.1:0"}]
outbound: {type: direct}
web: {listen: "off"}
certificate:
  boringfail: true
  upstream-ca: origin.pem
inspection:
  decrypt: ["127.0.0.1"]
storage: {enabled: false}
`)
	if err := os.WriteFile(filepath.Join(c.dataDir, "origin.pem"), root.PublicPEM(), 0600); err != nil {
		t.Fatal(err)
	}
	svc := bootConfig(t, c)
	client := throughProxy(t, svc["http"], &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         "other.invalid",
			NextProtos:         []string{"http/1.1"},
		},
	})
	got := getBody(t, client, request(t, "GET", origin.URL, nil), 200)
	if string(got) != "passthrough" {
		t.Fatalf("unexpected passthrough body %q", got)
	}
}
