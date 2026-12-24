package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/gorilla/websocket"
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
	"github.com/lsongdev/chroxy/inspection"
	"github.com/lsongdev/socks-go/socks"
)

func typedFrom(t *testing.T, yaml string) config {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(yaml), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := parse([]string{"-d", dir}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestTypedExamples(t *testing.T) {
	for _, filename := range []string{"config.example.yaml", "config.example.test.yaml"} {
		raw, err := os.ReadFile(filename)
		if err != nil {
			t.Fatal(err)
		}
		c := typedFrom(t, string(raw))
		if c.typed == nil || len(c.typed.Inbound) == 0 || c.typed.Outbound == nil {
			t.Fatalf("invalid example %s", filename)
		}
		material, err := certificate.Load(c.typed.Certificate, c.dataDir)
		if err != nil {
			t.Fatal(err)
		}
		if filename == "config.example.test.yaml" {
			if material.Authority == nil {
				t.Fatal("missing sample CA")
			}
			if _, err := inspection.NewDecryption(material, c.typed.Inspection.Decrypt); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestTypedDebugScopeIsExplicit(t *testing.T) {
	c := typedFrom(t, `inbound: [{name: ordinary, type: http, listen: "127.0.0.1:0"}]
inspection: {decrypt: []}
`)
	if len(c.typed.Inspection.Decrypt) > 0 {
		t.Fatal("empty signing scope must not enable HTTPS debugging")
	}
	c = typedFrom(t, `inbound: [{name: test, type: http, listen: "127.0.0.1:0"}]
inspection: {decrypt: ["*"]}
`)
	if len(c.typed.Inspection.Decrypt) == 0 {
		t.Fatal("explicit certificate scope was lost")
	}
}

func TestTypedConfigValidation(t *testing.T) {
	for _, example := range []struct{ yaml, want string }{
		{"inbound: [{name: http, type: http, listen: '127.0.0.1:0', outbound: absent}]", "single outbound object"},
		{"inbound: [{name: http, type: http, listen: '127.0.0.1:0', isolated: true}]", "check keys and types"},
		{"inbound: []\ninspection: {decrypt: ['localhost']}", "TCP inbound"},
		{"inbound: [{name: http, type: http, listen: '127.0.0.1:0', https-debug: true}]", "check keys and types"},
		{"inbound: [{name: a, type: http, listen: '127.0.0.1:1234'}, {name: b, type: http, listen: '127.0.0.1:1234'}]", "duplicate"},
		{"inbound: [{name: a, type: http, listen: '127.0.0.1:0'}]\noutbound: [{name: a, type: direct},{name: a, type: direct}]", "single outbound object"},
		{"inbound: [{name: http, type: http, listen: '127.0.0.1:0'}]\ncertificate: {boringfail: true, auto-generate: true}", "boringfail"},
		{"inbound: [{name: http, type: http, listen: '127.0.0.1:0'}]\ncertificate: {boringfail: true, boringfail-mode: bogus}\ninspection: {decrypt: ['127.0.0.1']}", "boringfail-mode"},
		{"inbound: [{name: http, type: http, listen: '127.0.0.1:0'}]\ncertificate: {boringfail: true}", "inspection.decrypt"},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(example.yaml), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := parse([]string{"-d", dir}, io.Discard)
		if err == nil || !strings.Contains(err.Error(), example.want) {
			t.Fatalf("want %q got %v", example.want, err)
		}
	}
}

func TestTypedInboundsShareOutboundAndHTTPS(t *testing.T) {
	// Multiple inbounds share a route; the certificate policy selects only configured TLS targets.
	root, err := certificate.Open(filepath.Join(t.TempDir(), "origin-ca"), []string{"127.0.0.1", "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := root.Leaf("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "synthetic test")
	}))
	origin.TLS = &tls.Config{Certificates: []tls.Certificate{*leaf}}
	origin.StartTLS()
	defer origin.Close()
	var routed atomic.Int32
	upstream := &socks.Server{AllowAnonymous: true, Handler: func(ctx context.Context, r *socks.Request) error { routed.Add(1); return r.Forward(ctx, nil) }}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = upstream.Serve(listener) }()
	defer upstream.Close()
	defer listener.Close()
	yaml := `inbound:
  - {name: regular, type: http, listen: "127.0.0.1:0"}
  - {name: inspect, type: http, listen: "127.0.0.1:0"}
  - {name: socks, type: socks5, listen: "127.0.0.1:0"}
outbound:
  type: socks5
  url: "socks5://UPSTREAM"
web: {listen: "127.0.0.1:0"}
certificate:
  auto-generate: true
  upstream-ca: origin.pem
inspection:
  decrypt: ["127.0.0.1"]
`
	c := typedFrom(t, strings.ReplaceAll(yaml, "UPSTREAM", listener.Addr().String()))
	if err := os.WriteFile(filepath.Join(c.dataDir, "origin.pem"), root.PublicPEM(), 0600); err != nil {
		t.Fatal(err)
	}
	svc := bootConfig(t, c)
	debugCA := api(t, "GET", svc["Web"]+"api/ca.pem", 200)
	p, rest := pem.Decode(debugCA)
	if p == nil || p.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("CA download contains unexpected data")
	}
	client := func(address string, ca []byte) *http.Client {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			t.Fatal("invalid root")
		}
		return throughProxy(t, address, &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, NextProtos: []string{"http/1.1"}}})
	}
	inspection := client(svc["inspect"], debugCA)
	getBody(t, client(svc["regular"], debugCA), request(t, "GET", origin.URL, nil), 200)
	getBody(t, inspection, request(t, "GET", origin.URL, nil), 200)
	if routed.Load() != 4 {
		t.Fatalf("both HTTP inbounds must use shared outbound: %d", routed.Load())
	}
	socksClient := &socks.Client{Addr: svc["socks"]}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(debugCA)
	socksTransport := &http.Transport{DialContext: socksClient.DialContext, TLSClientConfig: &tls.Config{RootCAs: pool, NextProtos: []string{"http/1.1"}}}
	defer socksTransport.CloseIdleConnections()
	socksHTTP := &http.Client{Transport: socksTransport, Timeout: 5 * time.Second}
	getBody(t, socksHTTP, request(t, "GET", origin.URL, nil), 200)
	if routed.Load() != 6 {
		t.Fatalf("SOCKS TLS debug must use same outbound: %d", routed.Load())
	}
	waitFor(t, func() bool {
		records := history(t, svc["Web"], "?protocol=https&ingress=socks5-tcp").Records
		for _, r := range records {
			if r.Ended != nil && r.Received.Saved > 0 {
				return true
			}
		}
		return false
	})
	otherLeaf, err := root.Leaf("localhost")
	if err != nil {
		t.Fatal(err)
	}
	other := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "untargeted") }))
	other.TLS = &tls.Config{Certificates: []tls.Certificate{*otherLeaf}}
	other.StartTLS()
	defer other.Close()
	untargeted := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)
	getBody(t, client(svc["regular"], root.PublicPEM()), request(t, "GET", untargeted, nil), 200)
	res, err := client(svc["regular"], debugCA).Get(untargeted)
	if err == nil {
		res.Body.Close()
		t.Fatal("untargeted hostname unexpectedly used debug CA")
	}

}

func TestLiveViewWithoutStorage(t *testing.T) {
	c := typedFrom(t, `inbound: [{name: http, type: http, listen: "127.0.0.1:0"}]
web: {listen: "127.0.0.1:0"}
inspection: {decrypt: ["127.0.0.1"], preview-bytes: 8}
storage: {enabled: false}
`)
	svc := bootConfig(t, c)
	if got := api(t, "GET", svc["Web"]+"api/status", 200); !bytes.Contains(got, []byte(`"storage":"disabled"`)) {
		t.Fatalf("storage not disabled: %s", got)
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "fixture body")
	}))
	defer origin.Close()
	liveURL := svc["Web"] + "api/recent?protocol=http"
	client := throughProxy(t, svc["http"], &http.Transport{})
	getBody(t, client, request(t, "GET", origin.URL, nil), 200)
	var p inspection.Page
	waitFor(t, func() bool {
		if err := json.Unmarshal(api(t, "GET", liveURL, 200), &p); err != nil {
			t.Fatal(err)
		}
		return len(p.Records) == 1 && p.Records[0].Ended != nil
	})
	id := p.Records[0].ID
	getBody(t, http.DefaultClient, request(t, "GET", svc["Web"]+"api/records/"+id, nil), 200)
	if got := api(t, "GET", svc["Web"]+"api/records/"+id+"/preview/received", 200); string(got) != "fixture " {
		t.Fatalf("bad preview %q", got)
	}
	if _, err := os.Stat(filepath.Join(c.dataDir, "index.sqlite")); !os.IsNotExist(err) {
		t.Fatal("database created with storage disabled")
	}
	wsURL := strings.Replace(svc["Web"], "http://", "ws://", 1) + "api/events?after=0"
	ws, _, err := (&websocket.Dialer{HandshakeTimeout: 3 * time.Second}).Dial(wsURL, http.Header{"Origin": {strings.TrimSuffix(svc["Web"], "/")}})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	var event struct{ Events []inspection.Event }
	for len(event.Events) == 0 {
		if err := ws.ReadJSON(&event); err != nil {
			t.Fatal(err)
		}
	}
	api(t, "DELETE", svc["Web"]+"api/history", 204)
	if err := json.Unmarshal(api(t, "GET", liveURL, 200), &p); err != nil || len(p.Records) != 0 {
		t.Fatal("live view was not cleared")
	}
	api(t, "GET", svc["Web"]+"api/records/"+id, 404)
}
