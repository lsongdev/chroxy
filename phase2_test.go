package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lsongdev/chroxy/certificate"
	"github.com/lsongdev/chroxy/inspection"
	"golang.org/x/net/dns/dnsmessage"
)

func phase2Config(t *testing.T) config {
	return testConfig(filepath.Join(t.TempDir(), "capture"), "", 24)
}

func TestHTTPSDebugScopeAndTLSVerification(t *testing.T) {
	var originRequests atomic.Int32
	root, err := certificate.Open(filepath.Join(t.TempDir(), "fixture"), []string{"127.0.0.1", "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	startTLS := func(host string, authority *certificate.Authority) *httptest.Server {
		t.Helper()
		leaf, err := authority.Leaf(host)
		if err != nil {
			t.Fatal(err)
		}
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			originRequests.Add(1)
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, strings.Repeat("synthetic HTTPS ", 6))
		}))
		s.Config.ErrorLog = log.New(io.Discard, "", 0)
		s.TLS = &tls.Config{Certificates: []tls.Certificate{*leaf}, MinVersion: tls.VersionTLS12}
		s.StartTLS()
		t.Cleanup(s.Close)
		return s
	}
	trusted := startTLS("127.0.0.1", root)
	mismatch := startTLS("localhost", root)
	passthrough := startTLS("localhost", root)
	passthrough.URL = strings.Replace(passthrough.URL, "127.0.0.1", "localhost", 1)
	untrustedRoot, err := certificate.Open(filepath.Join(t.TempDir(), "other-fixture"), []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	untrusted := startTLS("127.0.0.1", untrustedRoot)
	cfg := phase2Config(t)
	cfg.typed.Certificate.AutoGenerate = true
	cfg.typed.Certificate.UpstreamCA = filepath.Join(t.TempDir(), "upstream.pem")
	if err := os.WriteFile(cfg.typed.Certificate.UpstreamCA, root.PublicPEM(), 0600); err != nil {
		t.Fatal(err)
	}
	svc := bootConfig(t, cfg)
	public := api(t, "GET", svc["Web"]+"api/ca.pem", 200)
	block, rest := pem.Decode(public)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("CA endpoint returned more than one public certificate")
	}
	keyPath := filepath.Join(cfg.dataDir, "tls-debug", "authority.pem")
	private, err := os.Stat(keyPath)
	if err != nil || (runtime.GOOS != "windows" && private.Mode().Perm() != 0600) {
		t.Fatalf("private CA permissions: %v, %v", private, err)
	}

	clientFor := func(rootPEM []byte, name string) *http.Client {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(rootPEM) {
			t.Fatal("invalid fixture root")
		}
		return throughProxy(t, svc["HTTP"], &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS12},
		})
	}
	expectTLSFailure := func(client *http.Client, target string) {
		t.Helper()
		if r, err := client.Get(target); err == nil {
			r.Body.Close()
			t.Fatal("expected TLS client verification or handshake failure")
		}
	}
	debug := clientFor(public, "")
	ordinary := clientFor(root.PublicPEM(), "")
	expectTLSFailure(ordinary, trusted.URL)
	got := getBody(t, debug, request(t, "GET", trusted.URL+"/private-path?private=synthetic", nil), 200)
	if string(got) != strings.Repeat("synthetic HTTPS ", 6) {
		t.Fatalf("debug proxy changed response: %q", got)
	}
	expectTLSFailure(clientFor(public, "wrong.fixture.invalid"), trusted.URL)
	wrongHost := request(t, "GET", trusted.URL, nil)
	wrongHost.Host = "other.fixture.invalid"
	getBody(t, debug, wrongHost, 421)
	for _, target := range []*httptest.Server{mismatch, untrusted} {
		getBody(t, debug, request(t, "GET", target.URL, nil), 502)
	}
	getBody(t, ordinary, request(t, "GET", passthrough.URL, nil), 200)
	if count := originRequests.Load(); count != 2 {
		t.Fatalf("unexpected origin requests: %d", count)
	}
	var recorded inspection.Record
	waitFor(t, func() bool {
		for _, item := range history(t, svc["Web"], "?protocol=https").Records {
			if item.Status == 200 && item.Ended != nil {
				recorded = item
				return true
			}
		}
		return false
	})
	if recorded.ConnectionID == "" || recorded.Received.Saved != cfg.preview ||
		recorded.Received.Bytes != int64(len(got)) {
		t.Fatalf("HTTPS preview: %+v", recorded)
	}
	endpoint := svc["Web"] + "api/records/" + recorded.ID
	meta := api(t, "GET", endpoint, 200)
	if !strings.Contains(recorded.URL, "/private-path?private=[redacted]") || bytes.Contains(meta, []byte("private=synthetic")) {
		t.Fatal("HTTPS path missing or sensitive query retained")
	}
	if prefix := api(t, "GET", endpoint+"/preview/received", 200); !bytes.Equal(prefix, got[:cfg.preview]) {
		t.Fatalf("HTTPS preview differs: %q", prefix)
	}
	control := func(paused string) {
		req := request(t, "PUT", svc["Web"]+"api/capture", strings.NewReader(`{"paused":`+paused+`}`))
		getBody(t, http.DefaultClient, req, 200)
	}
	control("true")
	debug.CloseIdleConnections()
	ordinary.CloseIdleConnections()
	expectTLSFailure(debug, trusted.URL)
	getBody(t, ordinary, request(t, "GET", trusted.URL, nil), 200)
	control("false")
}

func TestSOCKSUDPAssociationAndDNS(t *testing.T) {
	servePacket := func(dns bool) (*net.UDPConn, *atomic.Int32) {
		t.Helper()
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		var count atomic.Int32
		go func() {
			buf := make([]byte, 8192)
			for {
				n, source, err := conn.ReadFromUDP(buf)
				if err != nil {
					return
				}
				count.Add(1)
				if dns && n > 4 {
					buf[2] |= 0x80 // Standard DNS reply flag.
				}
				_, _ = conn.WriteToUDP(buf[:n], source)
			}
		}()
		return conn, &count
	}
	dns, dnsRequests := servePacket(true)
	opaque, _ := servePacket(false)
	disallowed, excluded := servePacket(false)
	cfg := phase2Config(t)
	cfg.typed.Outbound.UDPTargets = []string{dns.LocalAddr().String(), opaque.LocalAddr().String()}
	cfg.dnsTargets = []string{dns.LocalAddr().String()}
	svc := bootConfig(t, cfg)
	transport, relay := associate(t, svc["SOCKS5"], 0)
	client, err := net.DialUDP("udp4", nil, relay)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	other, err := net.DialUDP("udp4", nil, relay)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	dnsName, err := dnsmessage.NewName("synthetic-private.fixture.invalid.")
	if err != nil {
		t.Fatal(err)
	}
	query := dnsmessage.Message{Header: dnsmessage.Header{ID: 39217},
		Questions: []dnsmessage.Question{{Name: dnsName, Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}}}
	payload, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	dst := dns.LocalAddr().(*net.UDPAddr).AddrPort()
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	sendPacket(t, client, dst, payload, 0)
	response := readPacket(t, client)
	if !bytes.Equal(response[10:12], payload[:2]) || response[12]&0x80 == 0 {
		t.Fatalf("unexpected DNS reply %x", response)
	}
	sendPacket(t, other, dst, payload, 0)
	sendPacket(t, client, dst, payload, 1)
	sendPacket(t, client, dst, bytes.Repeat([]byte{1}, 4097), 0)
	sendPacket(t, client, disallowed.LocalAddr().(*net.UDPAddr).AddrPort(), payload, 0)
	raw := []byte("opaque fixture")
	sendPacket(t, client, opaque.LocalAddr().(*net.UDPAddr).AddrPort(), raw, 0)
	if reply := readPacket(t, client); !bytes.Equal(reply[10:], raw) {
		t.Fatalf("opaque payload changed: %q", reply[10:])
	}
	if n := dnsRequests.Load(); n != 1 || excluded.Load() != 0 {
		t.Fatalf("unexpected forwarded packets: DNS=%d, outside scope=%d", n, excluded.Load())
	}

	var recs []inspection.Record
	waitFor(t, func() bool {
		recs = history(t, svc["Web"], "?protocol=dns").Records
		return len(recs) == 2
	})
	if recs[0].DNS == nil || !recs[0].DNS.Response || recs[1].DNS == nil || recs[1].DNS.Type != "TypeA" ||
		recs[0].ConnectionID == "" || recs[0].ConnectionID != recs[1].ConnectionID {
		t.Fatalf("DNS observations %+v", recs)
	}
	if data := api(t, "GET", svc["Web"]+"api/records/"+recs[1].ID, 200); bytes.Contains(data, []byte("fixture.invalid")) {
		t.Fatalf("DNS query name was persisted: %s", data)
	}
	setPaused := func(value string) {
		getBody(t, http.DefaultClient, request(t, "PUT", svc["Web"]+"api/capture", strings.NewReader(`{"paused":`+value+`}`)), 200)
	}
	setPaused("true")
	sendPacket(t, client, dst, payload, 0)
	_ = readPacket(t, client)
	setPaused("false")
	waitFor(t, func() bool {
		record := history(t, svc["Web"], "?protocol=socks-udp").Records[0]
		return record.Ended != nil && record.Error == "capture paused"
	})
	if paused := history(t, svc["Web"], "?protocol=dns").Records; len(paused) != 2 {
		t.Fatalf("paused DNS was observed: %d records", len(paused))
	}
	_ = transport.Close()
	nextControl, nextRelay := associate(t, svc["SOCKS5"], 0)
	nextUDP, err := net.DialUDP("udp4", nil, nextRelay)
	if err != nil {
		t.Fatal(err)
	}
	defer nextUDP.Close()
	var assocID string
	waitFor(t, func() bool {
		records := history(t, svc["Web"], "?protocol=socks-udp").Records
		if len(records) != 2 || records[0].Ended != nil {
			return false
		}
		assocID = records[0].ID
		return true
	})
	_ = nextControl.Close()
	waitFor(t, func() bool {
		records := history(t, svc["Web"], "?protocol=socks-udp").Records
		return records[0].ID == assocID && records[0].Ended != nil
	})
	sendPacket(t, nextUDP, dst, payload, 0)
	_ = nextUDP.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, err := nextUDP.Read(make([]byte, 8192)); err == nil {
		t.Fatalf("relay survived TCP close and returned %d bytes", n)
	}
}

func TestSOCKSUDPAssociationLimit(t *testing.T) {
	cfg := phase2Config(t)
	cfg.typed.Outbound.UDPTargets = []string{"127.0.0.1:53"}
	svc := bootConfig(t, cfg)
	var controls []net.Conn
	for range 32 {
		control, _ := associate(t, svc["SOCKS5"], 0)
		controls = append(controls, control)
	}
	_, reply := associationReply(t, svc["SOCKS5"], 0)
	if reply[1] != 1 {
		t.Fatalf("expected association limit failure, reply %v", reply)
	}
	_ = controls[0].Close()
	waitFor(t, func() bool {
		for _, r := range history(t, svc["Web"], "?protocol=socks-udp").Records {
			if r.Ended != nil {
				return true
			}
		}
		return false
	})
	_, _ = associate(t, svc["SOCKS5"], 0)
}

func associate(t *testing.T, server string, port uint16) (net.Conn, *net.UDPAddr) {
	t.Helper()
	c, reply := associationReply(t, server, port)
	if reply[1] != 0 || reply[3] != 1 {
		t.Fatalf("SOCKS UDP association %v", reply)
	}
	_ = c.SetDeadline(time.Time{})
	return c, &net.UDPAddr{IP: net.IPv4(reply[4], reply[5], reply[6], reply[7]), Port: int(binary.BigEndian.Uint16(reply[8:]))}
}

func associationReply(t *testing.T, server string, port uint16) (net.Conn, []byte) {
	t.Helper()
	c, err := net.DialTimeout("tcp", server, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(c, reply); err != nil || !bytes.Equal(reply, []byte{5, 0}) {
		t.Fatalf("SOCKS negotiation %v: %v", reply, err)
	}
	if _, err := c.Write(binary.BigEndian.AppendUint16([]byte{5, 3, 0, 1, 0, 0, 0, 0}, port)); err != nil {
		t.Fatal(err)
	}
	reply = make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatalf("SOCKS UDP association %v: %v", reply, err)
	}
	return c, reply
}

func sendPacket(t *testing.T, client *net.UDPConn, dst netip.AddrPort, payload []byte, frag byte) {
	t.Helper()
	packet := append([]byte{0, 0, frag, 1}, dst.Addr().Unmap().AsSlice()...)
	packet = binary.BigEndian.AppendUint16(packet, dst.Port())
	if _, err := client.Write(append(packet, payload...)); err != nil {
		t.Fatal(err)
	}
}

func readPacket(t *testing.T, client *net.UDPConn) []byte {
	t.Helper()
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 8192)
	n, err := client.Read(buf)
	if err != nil || n < 10 {
		t.Fatalf("UDP reply length %d: %v", n, err)
	}
	return buf[:n]
}
