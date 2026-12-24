package inbound

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/lsongdev/chroxy/inspection"
)

func (p *Proxy) connect(w http.ResponseWriter, r *http.Request) {
	if !validAuthority(r.Host, true) || r.URL.Host != r.Host || r.URL.Path != "" ||
		r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		http.Error(w, "CONNECT requires a host and port", http.StatusBadRequest)
		return
	}
	rec := p.flow(r, "tcp", r.Host)
	rec.Ingress = "http-connect"
	rec.Method = http.MethodConnect
	sent, recv := p.observer.Meter(rec, inspection.Body{}, 0), p.observer.Meter(rec, inspection.Body{}, 0)
	p.observer.Start(rec)
	var detection *inspection.TCPDetection
	defer func() {
		if detection != nil {
			rec = detection.Result(rec)
		}
		p.observer.Finish(rec, sent, recv)
	}()
	upstream, err := p.dial(r.Context(), "tcp", r.Host)
	if err != nil {
		rec.Error, rec.Status = "upstream connection failed", http.StatusBadGateway
		http.Error(w, rec.Error, rec.Status)
		return
	}
	defer upstream.Close()
	client, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		rec.Error, rec.Status = "tunnel unavailable", http.StatusInternalServerError
		http.Error(w, rec.Error, rec.Status)
		return
	}
	defer client.Close()
	if c, ok := r.Context().Value(connectionKey{}).(*clientConnection); ok {
		defer p.finishClient(c)
	}
	_ = client.SetDeadline(time.Now().Add(idleTimeout))
	_ = upstream.SetDeadline(time.Now().Add(idleTimeout))
	if err := establish(buffered); err != nil {
		rec.Error = "tunnel response failed"
		return
	}
	rec.Status = http.StatusOK
	if err := p.routeStream(r.Context(), client, upstream, buffered.Reader, r.Host, &rec, sent, recv, &detection); err != nil && rec.Error == "" {
		rec.Error = "tunnel interrupted"
	}
}

type meteredConn struct {
	net.Conn
	meter *inspection.Meter
}

func (c meteredConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.meter.Write(p[:n])
	return n, err
}

func (c meteredConn) CloseWrite() error {
	if tcp, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return tcp.CloseWrite()
	}
	return c.Close()
}

type trafficReader struct {
	reader io.Reader
	meter  *inspection.Meter
	touch  func()
}

func (r trafficReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if n != 0 {
		r.meter.Write(p[:n])
		r.touch()
	}
	return n, err
}

func relay(ctx context.Context, client, upstream net.Conn, input io.Reader, sent, recv *inspection.Meter) error {
	closeBoth := func() { client.Close(); upstream.Close() }
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	var mu sync.Mutex
	last := time.Now()
	touch := func() {
		mu.Lock()
		defer mu.Unlock()
		now := time.Now()
		if now.Sub(last) >= idleTimeout/4 {
			last = now
			_ = client.SetDeadline(now.Add(idleTimeout))
			_ = upstream.SetDeadline(now.Add(idleTimeout))
		}
	}
	copyHalf := func(dst net.Conn, src io.Reader, meter *inspection.Meter) error {
		_, err := io.Copy(dst, trafficReader{src, meter, touch})
		if err != nil {
			closeBoth()
			return err
		}
		if conn, ok := dst.(interface{ CloseWrite() error }); ok {
			return conn.CloseWrite()
		}
		return dst.Close()
	}
	done := make(chan error, 1)
	go func() { done <- copyHalf(upstream, input, sent) }()
	err := copyHalf(client, upstream, recv)
	return errors.Join(err, <-done)
}

// HTTPListener counts bytes at the client socket, including HTTP framing and
// any opaque tunnel. HTTP flow meters count bodies independently.
func (p *Proxy) HTTPListener(listener net.Listener) net.Listener {
	return countedListener{listener, p.observer}
}

type countedListener struct {
	net.Listener
	observer *inspection.Observer
}

func (l countedListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	record := l.observer.NewRecord("tcp", conn.RemoteAddr().String())
	record.Ingress = "http-client"
	return &httpClientConn{
		Conn: conn, record: record,
		inbound: l.observer.Meter(record, inspection.Body{}, 0), outbound: l.observer.Meter(record, inspection.Body{}, 0),
	}, nil
}

type httpClientConn struct {
	net.Conn
	record            inspection.Record
	inbound, outbound *inspection.Meter
}

func (c *httpClientConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.inbound.Write(p[:n])
	return n, err
}

func (c *httpClientConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.outbound.Write(p[:n])
	return n, err
}

func (c *httpClientConn) CloseWrite() error {
	if tcp, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return tcp.CloseWrite()
	}
	return c.Close()
}
