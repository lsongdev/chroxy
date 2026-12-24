package inbound

import (
	"bufio"
	"context"
	"crypto/tls"
	"net"
	"time"

	"github.com/lsongdev/chroxy/inspection"
	"github.com/lsongdev/chroxy/protocol"
	"github.com/lsongdev/socks-go/socks"
)

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
func (c bufferedConn) CloseWrite() error {
	if raw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return raw.CloseWrite()
	}
	return c.Close()
}

func (p *Proxy) inspectSOCKSStream(ctx context.Context, req *socks.Request, rec *inspection.Record, sent, recv *inspection.Meter, detection **inspection.TCPDetection) error {
	// SOCKS success must follow a successful origin dial.
	upstream, err := p.dial(ctx, "tcp", req.Address())
	if err != nil {
		rec.Error = "upstream connection failed"
		return err
	}
	defer upstream.Close()
	if err = req.Reply(socks.ReplySucceeded, upstream.LocalAddr()); err != nil {
		rec.Error = "SOCKS reply failed"
		return err
	}
	client := req.Conn
	err = p.routeStream(ctx, client, upstream, bufio.NewReaderSize(client, protocol.MaxProbe), req.Address(), rec, sent, recv, detection)
	if err != nil && rec.Error == "" {
		rec.Error = "SOCKS transfer failed"
	}
	return err
}

func targetPort(address string) string {
	_, port, err := net.SplitHostPort(address)
	if err != nil || port == "" {
		return "443"
	}
	return port
}

// routeStream is shared by HTTP CONNECT and SOCKS5. Future TCP inbounds only
// need to supply an established stream and verified target address.
func (p *Proxy) routeStream(ctx context.Context, client, upstream net.Conn, cr *bufio.Reader, target string, rec *inspection.Record, sent, recv *inspection.Meter, detection **inspection.TCPDetection) error {
	address, host := httpsAuthority(target, false)
	stop := context.AfterFunc(p.ctx, func() { _ = client.Close(); _ = upstream.Close() })
	defer stop()
	ur := bufio.NewReaderSize(upstream, protocol.MaxProbe)
	if rec.ID != "" && p.policy.Matches(host) && inspection.ProbeHTTP1TLS(client, upstream, cr, ur, host) {
		port := targetPort(address)
		var leaf *tls.Certificate
		var err error
		if p.policy.NeedsTarget() {
			leaf, err = p.policy.SelectTarget(host, port)
			if err != nil || leaf == nil {
				// Chain fetch failure or an active bypass: the upstream
				// connection is untouched, so fall through to passthrough.
				leaf, err = nil, nil
			}
		} else {
			leaf, err = p.policy.Select(host)
		}
		if err != nil {
			rec.Error = "HTTPS debug certificate unavailable"
			return err
		}
		if leaf != nil {
			_ = upstream.Close()
			p.serveTLSStream(ctx, client, cr, rec, sent, recv, leaf, address, host, port)
			return nil
		}
	}
	*detection = p.observer.DetectTCP(*rec, sent, recv)
	_ = client.SetDeadline(time.Now().Add(idleTimeout))
	_ = upstream.SetDeadline(time.Now().Add(idleTimeout))
	return relay(p.ctx, client, bufferedConn{upstream, ur}, cr, sent, recv)
}
