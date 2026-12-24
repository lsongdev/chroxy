package inspection

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/lsongdev/chroxy/protocol"
)

func TestProbeServerFirstPreservesBytes(t *testing.T) {
	client, peer := net.Pipe()
	origin, banner := net.Pipe()
	defer client.Close()
	defer peer.Close()
	defer origin.Close()
	defer banner.Close()
	cr, ur := bufio.NewReaderSize(client, protocol.MaxProbe), bufio.NewReaderSize(origin, protocol.MaxProbe)
	go func() { _, _ = banner.Write([]byte("fixture greeting")) }()
	if ProbeHTTP1TLS(client, origin, cr, ur, "fixture.invalid") {
		t.Fatal("server-first protocol intercepted")
	}
	buf := make([]byte, len("fixture greeting"))
	if _, err := io.ReadFull(ur, buf); err != nil || string(buf) != "fixture greeting" {
		t.Fatalf("server bytes lost: %q %v", buf, err)
	}
	go func() { _, _ = peer.Write([]byte("fixture reply")) }()
	client.SetReadDeadline(time.Now().Add(time.Second))
	buf = make([]byte, len("fixture reply"))
	if _, err := io.ReadFull(cr, buf); err != nil || string(buf) != "fixture reply" {
		t.Fatalf("client relay read was broken: %q %v", buf, err)
	}
}

func TestProbeOnlyCompatibleHTTPS(t *testing.T) {
	for _, tc := range []struct {
		alpn       []string
		name, host string
		want       bool
	}{
		{[]string{"h2", "http/1.1"}, "fixture.invalid", "fixture.invalid", true},
		{[]string{"h2"}, "fixture.invalid", "fixture.invalid", false},
		{nil, "fixture.invalid", "fixture.invalid", false},
		{[]string{"http/1.1"}, "other.invalid", "fixture.invalid", false},
	} {
		c, peer := net.Pipe()
		up, remote := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = tls.Client(peer, &tls.Config{ServerName: tc.name, NextProtos: tc.alpn, MinVersion: tls.VersionTLS12}).Handshake()
		}()
		cr, ur := bufio.NewReaderSize(c, protocol.MaxProbe), bufio.NewReaderSize(up, protocol.MaxProbe)
		got := ProbeHTTP1TLS(c, up, cr, ur, tc.host)
		if got != tc.want {
			t.Errorf("ALPN %v, host %q: got %t want %t", tc.alpn, tc.host, got, tc.want)
		}
		b, err := cr.Peek(1)
		if err != nil || b[0] != 22 {
			t.Error("TLS prefix lost on probe")
		}
		c.Close()
		peer.Close()
		up.Close()
		remote.Close()
		<-done
	}
}
