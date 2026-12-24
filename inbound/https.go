package inbound

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lsongdev/chroxy/inspection"
)

// ConfigureCertificatePolicy installs the same inspection policy for any inbound.
func (p *Proxy) ConfigureCertificatePolicy(policy *inspection.Decryption, roots *x509.CertPool) {
	p.policy = policy
	p.transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	p.transport.TLSHandshakeTimeout = 10 * time.Second
}

func httpsAuthority(value string, defaultPort bool) (address, host string) {
	if !validAuthority(value, !defaultPort) {
		return "", ""
	}
	host, port, err := net.SplitHostPort(value)
	if err != nil {
		host, port = strings.Trim(value, "[]"), "443"
	}
	number, _ := strconv.ParseUint(port, 10, 16)
	host = normalizedName(host)
	return net.JoinHostPort(host, strconv.FormatUint(number, 10)), host
}

func normalizedName(host string) string {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().String()
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// serveTLSStream handles the authorized TLS/HTTP stream independently of
// the ingress handshake (HTTP CONNECT or SOCKS5).
func (p *Proxy) serveTLSStream(ctx context.Context, raw net.Conn, reader *bufio.Reader, record *inspection.Record, sent, recv *inspection.Meter, leaf *tls.Certificate, address, host, port string) {
	conn := &debugConn{Conn: raw, reader: reader, sent: sent, recv: recv, done: make(chan struct{})}
	defer conn.Close()
	stop := context.AfterFunc(p.ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	serverTLS := tls.Server(conn, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName != "" && normalizedName(hello.ServerName) != host {
				return nil, errors.New("TLS server name disagrees with tunnel target")
			}
			return leaf, nil
		},
	})
	if err := serverTLS.HandshakeContext(p.ctx); err != nil {
		record.Error = "HTTPS client handshake failed"
		p.policy.ReportHandshakeFailure(host, port, err)
		return
	}
	p.policy.ReportHandshakeSuccess(host, port)
	record.Protocol, record.Evidence = "tls", "Local TLS handshake"
	_ = conn.SetDeadline(time.Time{})
	innerCtx := context.WithValue(ctx, connectionKey{}, &clientConnection{record: *record})
	s := &http.Server{
		ErrorLog: log.New(io.Discard, "", 0), ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 128 << 10,
		BaseContext: func(net.Listener) context.Context { return innerCtx },
		Handler: http.HandlerFunc(func(w http.ResponseWriter, inner *http.Request) {
			innerAddress, _ := httpsAuthority(inner.Host, true)
			if innerAddress != address || inner.Method == http.MethodConnect ||
				inner.URL.Host != "" || inner.URL.Scheme != "" || inner.URL.Opaque != "" ||
				inner.URL.User != nil || inner.URL.Fragment != "" {
				w.Header().Set("Connection", "close")
				http.Error(w, "HTTPS request is outside the tunnel scope", http.StatusMisdirectedRequest)
				return
			}
			inner.URL.Scheme, inner.URL.Host = "https", address
			p.forwardHTTP(w, inner, "https")
		}),
	}
	_ = s.Serve(&debugListener{Conn: serverTLS, done: conn.done})
	wait, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := s.Shutdown(wait); err != nil {
		_ = s.Close()
	}
}

func establish(buffered *bufio.ReadWriter) error {
	if _, err := buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return err
	}
	return buffered.Flush()
}

type debugConn struct {
	net.Conn
	reader     *bufio.Reader
	sent, recv *inspection.Meter
	done       chan struct{}
	once       sync.Once
}

func (c *debugConn) Read(p []byte) (int, error) {
	n, err := c.reader.Read(p)
	c.sent.Write(p[:n])
	return n, err
}

func (c *debugConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.recv.Write(p[:n])
	return n, err
}

func (c *debugConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.done) })
	return err
}

// net/http serves one intercepted TLS connection using its normal HTTP parser.
type debugListener struct {
	net.Conn
	done   chan struct{}
	served bool
}

func (l *debugListener) Accept() (net.Conn, error) {
	if !l.served {
		l.served = true
		return l.Conn, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *debugListener) Addr() net.Addr { return l.LocalAddr() }
