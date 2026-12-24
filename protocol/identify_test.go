package protocol

import (
	"encoding/binary"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestIdentifyTCP(t *testing.T) {
	for _, test := range []struct {
		wire   string
		server bool
		want   string
	}{
		{"GET /synthetic HTTP/1.1\r\nHost: example.invalid\r\n\r\n", false, "http"},
		{"HTTP/1.1 204 No Content\r\n\r\n", true, "http"},
		{string(http2Preface), false, "http"},
		{"GET synthetic text\r\n", false, ""},
		{"HTTP/1.1 okay\r\n", true, ""},
		{"unidentified stream", false, ""},
	} {
		got, _ := IdentifyTCP([]byte(test.wire), test.server)
		if got.Protocol != test.want {
			t.Errorf("classify %q = %q, want %q", test.wire, got.Protocol, test.want)
		}
	}
	if got, next := IdentifyTCP([]byte("GE"), false); got.Protocol != "" || next <= 2 {
		t.Fatal("partial HTTP line was classified or abandoned")
	}
}

func TestTLSHelloEvidence(t *testing.T) {
	alpn := []byte{0, 16, 0, 11, 0, 9, 8, 'h', 't', 't', 'p', '/', '1', '.', '1'}
	client := make([]byte, 34)
	client[0], client[1] = 3, 3
	client = append(client, 0, 0, 2, 0xc0, 0x2f, 1, 0)
	client = binary.BigEndian.AppendUint16(client, uint16(len(alpn)))
	client = append(client, alpn...)
	match, _ := IdentifyTCP(tlsFrame(hello(1, client)), false)
	if match.Protocol != "tls" || !match.HTTPALPN {
		t.Fatalf("client offer is only a TLS hint: %+v", match)
	}

	server := make([]byte, 34)
	server[0], server[1] = 3, 3
	server = append(server, 0, 0xc0, 0x2f, 0)
	server12 := binary.BigEndian.AppendUint16(server, uint16(len(alpn)))
	buf := hello(2, append(server12, alpn...))
	fragmented := append(tlsFrame(buf[:30]), tlsFrame(buf[30:])...)
	if match, _ := IdentifyTCP(fragmented, true); match.Protocol != "https" {
		t.Fatalf("visible TLS 1.2 HTTP negotiation: %+v", match)
	}
	if match, next := IdentifyTCP(fragmented[:45], true); match.Protocol != "" || next <= 45 {
		t.Fatalf("incomplete server hello: %+v, next=%d", match, next)
	}

	modern := []byte{0, 43, 0, 2, 3, 4}
	server13 := binary.BigEndian.AppendUint16(server, uint16(len(alpn)+len(modern)))
	server13 = append(server13, modern...)
	server13 = append(server13, alpn...)
	if match, _ := IdentifyTCP(tlsFrame(hello(2, server13)), true); match.Protocol != "tls" {
		t.Fatalf("TLS 1.3 must stay TLS: %+v", match)
	}
}

func hello(kind byte, payload []byte) []byte {
	size := len(payload)
	return append([]byte{kind, byte(size >> 16), byte(size >> 8), byte(size)}, payload...)
}

func tlsFrame(payload []byte) []byte {
	return append(binary.BigEndian.AppendUint16([]byte{22, 3, 3}, uint16(len(payload))), payload...)
}

func TestDNSRequiresQuestionAndValidFraming(t *testing.T) {
	name := dnsmessage.MustNewName("synthetic.fixture.")
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 5},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	wire, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if got := DecodeDNS(wire); got == nil || got.Type != "TypeA" {
		t.Fatalf("valid query: %+v", got)
	}
	framed := append(binary.BigEndian.AppendUint16(nil, uint16(len(wire))), wire...)
	if got, _ := IdentifyTCP(framed, false); got.Protocol != "dns" {
		t.Fatalf("framed DNS: %+v", got)
	}
	if DecodeDNS(make([]byte, 12)) != nil || DecodeDNS(wire[:len(wire)-1]) != nil {
		t.Fatal("recognized an empty or truncated packet as DNS")
	}
}
