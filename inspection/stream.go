package inspection

import (
	"bufio"
	"github.com/lsongdev/chroxy/protocol"
	"net"
	"time"
)

// Only selected targets are probed; both buffered readers remain owned by
// the caller and every buffered byte must be preserved when relaying.
const inspectWait = 2 * time.Second

type peekResult struct {
	side int
	err  error
}

// ProbeHTTP1TLS waits for the first available byte in either direction,
// then inspects only a bounded TLS ClientHello prefix. No port guessing,
// and other TLS protocols or h2-only offers remain opaque.
func ProbeHTTP1TLS(client, upstream net.Conn, cr, ur *bufio.Reader, host string) bool {
	deadline := time.Now().Add(inspectWait)
	_ = client.SetReadDeadline(deadline)
	_ = upstream.SetReadDeadline(deadline)
	defer func() { _ = client.SetReadDeadline(time.Time{}); _ = upstream.SetReadDeadline(time.Time{}) }()
	results := make(chan peekResult, 2)
	go func() { _, err := cr.Peek(1); results <- peekResult{side: 0, err: err} }()
	go func() { _, err := ur.Peek(1); results <- peekResult{side: 1, err: err} }()
	first := <-results
	if first.side == 1 {
		_ = client.SetReadDeadline(time.Now())
		<-results
		return false
	}
	// Stop the remote read and preserve anything it may already have received.
	_ = upstream.SetReadDeadline(time.Now())
	second := <-results
	if first.err != nil || second.err == nil || ur.Buffered() > 0 {
		return false
	}
	for need := 1; need > 0 && need <= protocol.MaxProbe; {
		data, err := cr.Peek(need)
		if err != nil {
			return false
		}
		if data[0] != 22 {
			return false
		}
		match, next := protocol.IdentifyTCP(data, false)
		if next == 0 {
			return match.Protocol == "tls" && match.HTTP1ALPN && (match.ServerName == "" || match.ServerName == protocol.NormalizeHost(host))
		}
		if next <= need {
			return false
		}
		need = next
	}
	return false
}
