package inbound

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lsongdev/chroxy/inspection"
	"github.com/lsongdev/chroxy/outbound"
	"github.com/lsongdev/socks-go/socks"
)

const (
	maxAssociations = 32
	maxUDPPayload   = 4096
	udpIdleTimeout  = 30 * time.Second
)

// ConfigureUDP enables scoped UDP associations before the listener starts.
func (p *Proxy) ConfigureUDP(routes *outbound.PacketRoutes) {
	if routes != nil {
		p.udp = routes
		p.udpSlots = make(chan struct{}, maxAssociations)
	}
}

func (p *Proxy) associateUDP(ctx context.Context, req *socks.Request) (result error) {
	if p.udp == nil {
		return socks.ReplyCommandNotSupported
	}
	peer, ok := req.RemoteAddr.(*net.TCPAddr)
	if !ok {
		return socks.ReplyNotAllowed
	}
	peerIP := peer.AddrPort().Addr().Unmap()
	requested, err := netip.ParseAddr(req.Host)
	if err != nil || (!requested.IsUnspecified() && requested.Unmap() != peerIP) {
		return socks.ReplyNotAllowed
	}
	local, ok := req.Conn.LocalAddr().(*net.TCPAddr)
	if !ok || !local.IP.IsLoopback() || !peerIP.IsLoopback() {
		return socks.ReplyNotAllowed
	}
	select {
	case p.udpSlots <- struct{}{}:
		defer func() { <-p.udpSlots }()
	default:
		return socks.ReplyGeneralFailure
	}
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: local.IP})
	if err != nil {
		return err
	}
	defer relay.Close()
	if err := req.Reply(socks.ReplySucceeded, relay.LocalAddr()); err != nil {
		return err
	}
	a := &association{
		proxy: p, relay: relay, record: p.observer.NewRecord("udp", req.RemoteAddr.String()),
		targets: make(map[netip.AddrPort]*udpPeer),
	}
	a.record.Ingress = "socks5-udp"
	a.record.Target = relay.LocalAddr().String()
	a.sent, a.recv = p.observer.Meter(a.record, inspection.Body{}, 0), p.observer.Meter(a.record, inspection.Body{}, 0)
	p.observer.Start(a.record)
	defer func() {
		if result != nil {
			a.record.Error = "UDP relay interrupted"
		}
		p.observer.Finish(a.record, a.sent, a.recv)
	}()

	// The control connection owns this association. EOF or shutdown unblocks
	// the relay and closes all associated sockets.
	controlDone := make(chan struct{})
	go func() {
		defer close(controlDone)
		var unused [1]byte
		_, _ = req.Conn.Read(unused[:])
		_ = relay.Close()
	}()
	stop := context.AfterFunc(ctx, func() { _ = relay.Close() })
	defer stop()
	defer func() {
		_ = req.Conn.Close()
		<-controlDone
		for _, peer := range a.targets {
			_ = peer.conn.Close()
		}
		a.active.Wait()
	}()
	return a.run(peerIP, req.Port)
}

type association struct {
	proxy      *Proxy
	relay      *net.UDPConn
	record     inspection.Record
	sent, recv *inspection.Meter
	targets    map[netip.AddrPort]*udpPeer
	active     sync.WaitGroup
}

type udpPeer struct {
	conn *net.UDPConn
	done atomic.Bool
}

func (a *association) run(peer netip.Addr, sourcePort uint16) error {
	const longestHeader = 22
	buf := make([]byte, maxUDPPayload+longestHeader+1)
	if err := a.relay.SetReadDeadline(time.Now().Add(udpIdleTimeout)); err != nil {
		return nil
	}
	for {
		n, source, err := a.relay.ReadFromUDPAddrPort(buf)
		if err != nil {
			var ioErr net.Error
			if errors.Is(err, net.ErrClosed) || (errors.As(err, &ioErr) && ioErr.Timeout()) {
				return nil
			}
			return err
		}
		if source.Addr().Unmap() != peer || (sourcePort != 0 && source.Port() != sourcePort) {
			continue
		}
		target, payload, ok := decodeDatagram(buf[:n])
		if !ok || len(payload) > maxUDPPayload || !a.proxy.udp.Allows(target) {
			continue
		}
		sourcePort = source.Port()
		out := a.targets[target]
		if out == nil || out.done.Load() {
			if out != nil {
				_ = out.conn.Close()
			}
			conn, err := a.proxy.udp.Dial(target)
			if err != nil {
				continue
			}
			out = &udpPeer{conn: conn}
			a.targets[target] = out
			a.active.Go(func() {
				defer out.done.Store(true)
				a.respond(out.conn, source, target)
			})
		}
		_ = out.conn.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := out.conn.Write(payload); err != nil {
			continue
		}
		_ = a.relay.SetReadDeadline(time.Now().Add(udpIdleTimeout))
		a.sent.Write(payload)
		a.observeDNS(target, payload, false)
	}
}

func (a *association) respond(conn *net.UDPConn, source, target netip.AddrPort) {
	header := appendUDPAddress(make([]byte, 3, maxUDPPayload+23), target)
	buf := append(header, make([]byte, maxUDPPayload+1)...)
	for {
		n, err := conn.Read(buf[len(header):])
		if err != nil {
			return
		}
		if n > maxUDPPayload {
			continue
		}
		if _, err := a.relay.WriteToUDPAddrPort(buf[:len(header)+n], source); err != nil {
			return
		}
		payload := buf[len(header) : len(header)+n]
		a.recv.Write(payload)
		a.observeDNS(target, payload, true)
	}
}

func (a *association) observeDNS(target netip.AddrPort, payload []byte, received bool) {
	if a.proxy.udp.InspectDNS(target) {
		a.proxy.observer.ObserveDNS(a.record, target.String(), payload, received)
	}
}

// RFC 1928 UDP framing. An explicit IP route is required and FRAG is dropped.
func decodeDatagram(raw []byte) (netip.AddrPort, []byte, bool) {
	if len(raw) < 4 || raw[0] != 0 || raw[1] != 0 || raw[2] != 0 {
		return netip.AddrPort{}, nil, false
	}
	var width int
	switch raw[3] {
	case 1:
		width = net.IPv4len
	case 4:
		width = net.IPv6len
	default:
		return netip.AddrPort{}, nil, false
	}
	if len(raw) < 4+width+2 {
		return netip.AddrPort{}, nil, false
	}
	ip, _ := netip.AddrFromSlice(raw[4 : 4+width])
	port := binary.BigEndian.Uint16(raw[4+width:])
	return netip.AddrPortFrom(ip.Unmap(), port), raw[6+width:], true
}

func appendUDPAddress(header []byte, target netip.AddrPort) []byte {
	if target.Addr().Is4() {
		header = append(header, 1)
	} else {
		header = append(header, 4)
	}
	header = append(header, target.Addr().AsSlice()...)
	return binary.BigEndian.AppendUint16(header, target.Port())
}
