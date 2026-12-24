package inspection

import (
	"sync"

	"github.com/lsongdev/chroxy/protocol"
)

// TCPDetection shares the result of inspecting the two directions of a TCP
// tunnel. The prefix buffers belong to the meters, and are never persisted.
type TCPDetection struct {
	observer *Observer
	base     Record
	mu       sync.Mutex
	match    protocol.Match
}

func (o *Observer) DetectTCP(base Record, sent, recv *Meter) *TCPDetection {
	d := &TCPDetection{observer: o, base: base}
	if base.ID != "" {
		sent.probe = &streamProbe{detection: d, next: 1}
		recv.probe = &streamProbe{detection: d, fromServer: true, next: 1}
	}
	return d
}

func (d *TCPDetection) Result(r Record) Record {
	d.mu.Lock()
	defer d.mu.Unlock()
	return withMatch(r, d.match)
}

func withMatch(r Record, m protocol.Match) Record {
	if m.Protocol != "" {
		r.Protocol, r.Evidence, r.HTTPALPN = m.Protocol, m.Evidence, m.HTTPALPN
	}
	return r
}

func (d *TCPDetection) describe(m protocol.Match) {
	if m.Protocol == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	old := d.match
	switch {
	case old.Protocol == "":
	case old.Protocol == "tls" && (m.Protocol == "https" || (m.Protocol == "tls" && !old.HTTPALPN && m.HTTPALPN)):
	default:
		return
	}
	d.match = m
	d.observer.enqueue(Observation{Record: withMatch(d.base, m), Identified: true})
}

type streamProbe struct {
	detection  *TCPDetection
	prefix     []byte
	fromServer bool
	next       int
}

func (p *streamProbe) observe(data []byte) {
	if len(data) == 0 || p.next == 0 {
		return
	}
	if p.prefix == nil {
		select {
		case p.detection.observer.probes <- struct{}{}:
			p.prefix = make([]byte, 0, protocol.MaxProbe)
		default:
			p.next = 0
			return
		}
	}
	p.prefix = append(p.prefix, data[:min(len(data), protocol.MaxProbe-len(p.prefix))]...)
	if len(p.prefix) < p.next && len(p.prefix) < protocol.MaxProbe {
		return
	}
	match, next := protocol.IdentifyTCP(p.prefix, p.fromServer)
	p.detection.describe(match)
	p.next = next
	if next == 0 || next > protocol.MaxProbe || len(p.prefix) == protocol.MaxProbe {
		p.release()
	}
}

func (p *streamProbe) release() {
	if p.prefix != nil {
		clear(p.prefix)
		p.prefix = nil
		<-p.detection.observer.probes
	}
	p.next = 0
}
