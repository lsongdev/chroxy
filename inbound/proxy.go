package inbound

import (
	"context"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lsongdev/chroxy/inspection"
	"github.com/lsongdev/chroxy/outbound"
	"github.com/lsongdev/socks-go/socks"
)

const idleTimeout = 2 * time.Minute

type Proxy struct {
	observer     *inspection.Observer
	dial         outbound.TCPDialer
	previewLimit int
	policy       *inspection.Decryption
	udp          *outbound.PacketRoutes
	udpSlots     chan struct{}
	transport    *http.Transport
	reverse      *httputil.ReverseProxy
	ctx          context.Context
	cancel       context.CancelFunc
	connections  sync.Map
	active       sync.WaitGroup
	mu           sync.Mutex
	closing      bool
}

func New(observer *inspection.Observer, dial outbound.TCPDialer, previewLimit int) *Proxy {
	if dial == nil {
		dial, _ = outbound.TCP("direct")
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &Proxy{
		observer: observer, dial: dial,
		previewLimit: previewLimit, ctx: ctx, cancel: cancel,
		transport: &http.Transport{
			DialContext: dial, DisableCompression: true,
			MaxIdleConns: 64, MaxIdleConnsPerHost: 8, IdleConnTimeout: 60 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second, ExpectContinueTimeout: time.Second,
			MaxResponseHeaderBytes: 256 << 10,
		},
	}
	p.reverse = &httputil.ReverseProxy{
		Transport: p.transport,
		ErrorLog:  log.New(io.Discard, "", 0),
		Rewrite: func(req *httputil.ProxyRequest) {
			req.Out.Host = req.In.URL.Host
			// Forward the incoming query to its origin without storing it.
			req.Out.URL.RawQuery = req.In.URL.RawQuery
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, _ error) {
			state := r.Context().Value(exchangeKey{}).(*exchange)
			state.record.Error = "upstream request failed"
			state.record.Status = http.StatusBadGateway
			http.Error(w, "upstream request failed", http.StatusBadGateway)
		},
		ModifyResponse: p.observeResponse,
	}
	return p
}

type connectionKey struct{}
type exchangeKey struct{}

type clientConnection struct {
	record     inspection.Record
	sent, recv *inspection.Meter
	once       sync.Once
}

func (p *Proxy) HTTPServer() *http.Server {
	return &http.Server{
		Handler: p, ErrorLog: log.New(io.Discard, "", 0),
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 128 << 10,
		BaseContext: func(net.Listener) context.Context { return p.ctx },
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			c := &clientConnection{}
			if metered, ok := conn.(*httpClientConn); ok {
				c.record = metered.record
				c.sent, c.recv = metered.inbound, metered.outbound
			} else {
				c.record = p.observer.NewRecord("tcp", conn.RemoteAddr().String())
				c.record.Ingress = "http-client"
			}
			p.connections.Store(conn, c)
			p.observer.Start(c.record)
			return context.WithValue(ctx, connectionKey{}, c)
		},
		ConnState: func(conn net.Conn, state http.ConnState) {
			if state == http.StateClosed {
				if c, ok := p.connections.LoadAndDelete(conn); ok {
					p.finishClient(c.(*clientConnection))
				}
			}
			if state == http.StateHijacked {
				p.connections.Delete(conn)
			}
		},
	}
}

func (p *Proxy) finishClient(c *clientConnection) {
	c.once.Do(func() { p.observer.Finish(c.record, c.sent, c.recv) })
}

func (p *Proxy) begin() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closing {
		return false
	}
	p.active.Add(1)
	return true
}

func (p *Proxy) Close() {
	p.mu.Lock()
	p.closing = true
	p.cancel()
	p.mu.Unlock()
	p.transport.CloseIdleConnections()
}

func (p *Proxy) Wait() { p.active.Wait() }

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !p.begin() {
		http.Error(w, "proxy stopping", http.StatusServiceUnavailable)
		return
	}
	defer p.active.Done()
	if r.Method == http.MethodConnect {
		p.connect(w, r)
		return
	}
	if r.URL.Scheme != "http" || r.URL.Opaque != "" || r.URL.User != nil ||
		r.URL.Fragment != "" || !validAuthority(r.URL.Host, false) {
		http.Error(w, "use an absolute http:// target or CONNECT", http.StatusBadRequest)
		return
	}
	p.forwardHTTP(w, r, "http")
}

func (p *Proxy) forwardHTTP(w http.ResponseWriter, r *http.Request, protocol string) {
	if r.Header.Get("Upgrade") != "" {
		http.Error(w, "HTTP upgrade is unavailable", http.StatusNotImplemented)
		return
	}
	state := &exchange{record: p.flow(r, protocol, r.URL.Host)}
	state.record.Method = safeMethod(r.Method)
	if protocol == "https" {
		state.record.Ingress = "https-debug"
		if conn, ok := r.Context().Value(connectionKey{}).(*clientConnection); ok && conn.record.Ingress == "socks5-tcp" {
			state.record.Ingress = "socks5-tcp"
		}
	} else {
		state.record.Ingress = "explicit-http"
	}
	state.preview = p.policy.Matches(r.URL.Hostname())
	if state.preview {
		state.record.URL = inspectedURL(r.URL)
		state.record.Request = snapshotHeaders(r.Header, r.Proto, r.Host, r.ContentLength, r.TransferEncoding)
	}
	p.observer.Start(state.record)
	defer func() {
		if cause := recover(); cause != nil {
			state.record.Error = "transfer interrupted"
			p.observer.Finish(state.record, state.sent, state.recv)
			panic(cause)
		}
		if r.Context().Err() != nil && state.record.Error == "" {
			state.record.Error = "transfer interrupted"
		}
		p.observer.Finish(state.record, state.sent, state.recv)
	}()
	limit := 0
	if state.preview {
		limit = p.previewLimit
	}
	state.sent = p.observer.Meter(state.record, bodyMetadata(r.Header), limit)
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = meteredBody{r.Body, state.sent}
	}
	p.reverse.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), exchangeKey{}, state)))
}

func (p *Proxy) flow(r *http.Request, protocol, target string) inspection.Record {
	record := p.observer.NewRecord(protocol, r.RemoteAddr)
	record.Target = strings.ToLower(target)
	if conn, ok := r.Context().Value(connectionKey{}).(*clientConnection); ok && record.SameCapture(conn.record) {
		record.ConnectionID = conn.record.ID
	}
	return record
}

func (p *Proxy) SocksServer() *socks.Server {
	return &socks.Server{
		AllowAnonymous: true, IdleTimeout: idleTimeout, HandshakeTimeout: 10 * time.Second,
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		Handler: p.serveSOCKS,
	}
}

func (p *Proxy) serveSOCKS(ctx context.Context, req *socks.Request) error {
	if !p.begin() {
		return socks.ReplyGeneralFailure
	}
	defer p.active.Done()
	if req.Command == socks.CmdUDPAssociate && p.udp != nil {
		return p.associateUDP(ctx, req)
	}
	rec := p.observer.NewRecord("tcp", req.RemoteAddr.String())
	rec.Ingress = "socks5-tcp"
	if req.Command == socks.CmdUDPAssociate {
		rec.Protocol, rec.Ingress = "udp", "socks5-udp"
	}
	if validHost(req.Host) {
		rec.Target = strings.ToLower(req.Address())
	}
	p.observer.Start(rec)
	sent, recv := p.observer.Meter(rec, inspection.Body{}, 0), p.observer.Meter(rec, inspection.Body{}, 0)
	var detection *inspection.TCPDetection
	defer func() {
		if detection != nil {
			rec = detection.Result(rec)
		}
		p.observer.Finish(rec, sent, recv)
	}()
	if req.Command != socks.CmdConnect {
		rec.Error = "SOCKS command unsupported"
		return socks.ReplyCommandNotSupported
	}
	if rec.Target == "" || req.Port == 0 {
		rec.Error = "invalid target"
		return socks.ReplyNotAllowed
	}
	if rec.ID != "" && p.policy.Matches(req.Host) {
		return p.inspectSOCKSStream(ctx, req, &rec, sent, recv, &detection)
	}
	detection = p.observer.DetectTCP(rec, sent, recv)
	req.Conn = meteredConn{req.Conn, sent}
	err := req.Forward(ctx, func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := p.dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return meteredConn{conn, recv}, nil
	})
	if err != nil {
		rec.Error = "SOCKS transfer failed"
	}
	return err
}

func validHost(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == ""
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for _, c := range label {
			if c != '-' && !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') {
				return false
			}
		}
	}
	return true
}

func validAuthority(target string, requirePort bool) bool {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		if requirePort {
			return false
		}
		if strings.HasPrefix(target, "[") && strings.HasSuffix(target, "]") {
			ip, err := netip.ParseAddr(target[1 : len(target)-1])
			return err == nil && ip.Is6() && ip.Zone() == ""
		}
		return !strings.ContainsAny(target, "[]:") && validHost(target)
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n > 0 && validHost(host)
}
