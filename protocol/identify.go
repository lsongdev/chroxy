package protocol

import (
	"bytes"
	"encoding/binary"
)

const MaxProbe = 4096

type Match struct {
	Protocol   string
	Evidence   string
	HTTPALPN   bool
	HTTP1ALPN  bool
	ServerName string
}

var http2Preface = []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")

// IdentifyTCP inspects a bounded stream prefix. It returns the next useful
// prefix length, or zero when the direction needs no more bytes.
func IdentifyTCP(data []byte, fromServer bool) (Match, int) {
	if len(data) == 0 {
		return Match{}, 1
	}
	if data[0] == 22 {
		return identifyTLS(data, fromServer)
	}
	if data[0] < MaxProbe/256 {
		if len(data) < 2 {
			return Match{}, 2
		}
		size := int(binary.BigEndian.Uint16(data))
		if size < 12 || size > MaxProbe-2 {
			return Match{}, 0
		}
		if len(data) < size+2 {
			return Match{}, size + 2
		}
		if dns := DecodeDNS(data[2 : size+2]); dns != nil && dns.Response == fromServer {
			return Match{Protocol: "dns", Evidence: "DNS message framing"}, 0
		}
		return Match{}, 0
	}
	if !fromServer && bytes.HasPrefix(http2Preface, data[:min(len(data), len(http2Preface))]) {
		if len(data) >= len(http2Preface) {
			return Match{Protocol: "http", Evidence: "HTTP/2 connection preface"}, 0
		}
		return Match{}, len(data) + 1
	}
	return identifyHTTP(data, fromServer)
}

func identifyHTTP(data []byte, fromServer bool) (Match, int) {
	const maxLine = 512
	if len(data) >= maxLine {
		data = data[:maxLine]
	}
	if fromServer {
		h := []byte("HTTP/1.")
		if !bytes.HasPrefix(h, data[:min(len(data), len(h))]) {
			return Match{}, 0
		}
	} else if !possibleMethod(data) {
		return Match{}, 0
	}
	line, _, ok := bytes.Cut(data, []byte("\r\n"))
	if !ok {
		if len(data) >= maxLine || bytes.IndexByte(data, '\n') >= 0 {
			return Match{}, 0
		}
		return Match{}, len(data) + 1
	}
	first, tail, ok := bytes.Cut(line, []byte(" "))
	if !ok {
		return Match{}, 0
	}
	second, tail, _ := bytes.Cut(tail, []byte(" "))
	if fromServer {
		if httpVersion(first) && len(second) == 3 &&
			second[0] >= '1' && second[0] <= '5' && digit(second[1]) && digit(second[2]) {
			return Match{Protocol: "http", Evidence: "HTTP response status line"}, 0
		}
		return Match{}, 0
	}
	if len(second) != 0 && httpVersion(tail) && bytes.IndexFunc(second, func(c rune) bool {
		return c < 0x21 || c > 0x7e
	}) == -1 {
		return Match{Protocol: "http", Evidence: "HTTP request line"}, 0
	}
	return Match{}, 0
}

func possibleMethod(data []byte) bool {
	for _, method := range []string{"GET ", "HEAD ", "POST ", "PUT ", "PATCH ", "DELETE ", "OPTIONS ", "TRACE ", "CONNECT "} {
		if bytes.HasPrefix([]byte(method), data[:min(len(data), len(method))]) {
			return true
		}
	}
	return false
}

func httpVersion(b []byte) bool {
	return bytes.Equal(b, []byte("HTTP/1.0")) || bytes.Equal(b, []byte("HTTP/1.1"))
}

func digit(c byte) bool { return c >= '0' && c <= '9' }

// identifyTLS reassembles just the first handshake message. The first record
// and the hello can both span reads. A TLS 1.3 ALPN selection is encrypted.
func identifyTLS(data []byte, fromServer bool) (Match, int) {
	const helloPrefix = 39 // Handshake header, legacy version, random, and session ID length.
	var hello [MaxProbe]byte
	var match Match
	count, offset := 0, 0
	expected := byte(1)
	if fromServer {
		expected = 2
	}
	for {
		if len(data)-offset < 5 {
			return match, offset + 5
		}
		header := data[offset : offset+5]
		size := int(binary.BigEndian.Uint16(header[3:]))
		if header[0] != 22 || header[1] != 3 || header[2] > 3 || size == 0 || size > 16384 {
			return match, 0
		}
		offset += 5
		chunk := min(size, len(data)-offset)
		count += copy(hello[count:], data[offset:offset+chunk])
		if count > 0 && hello[0] != expected {
			return match, 0
		}
		need := helloPrefix - count
		if count >= helloPrefix {
			helloSize := int(hello[1])<<16 | int(hello[2])<<8 | int(hello[3])
			if helloSize < 38 || hello[4] != 3 || hello[5] > 3 || hello[38] > 32 {
				return match, 0
			}
			match = Match{Protocol: "tls", Evidence: "TLS ClientHello"}
			if fromServer {
				match.Evidence = "TLS ServerHello"
			}
			need = helloSize + 4 - count
			if need <= 0 {
				return helloALPN(match, hello[4:helloSize+4], fromServer), 0
			}
		}
		if chunk < size {
			return match, offset + min(size, chunk+need)
		}
		offset += size
		if offset >= MaxProbe || count >= MaxProbe {
			return match, 0
		}
	}
}

func helloALPN(match Match, hello []byte, fromServer bool) Match {
	rest, ok := skipVector8(hello[34:])
	if !ok {
		return match
	}
	if fromServer {
		if len(rest) < 3 || rest[2] != 0 {
			return match
		}
		rest = rest[3:]
	} else {
		// Cipher suites are a uint16-length vector of uint16 codes.
		suites, remainder, ok := vector16(rest)
		if !ok || len(suites) < 2 || len(suites)%2 != 0 {
			return match
		}
		rest, ok = skipVector8(remainder)
		if !ok {
			return match
		}
	}
	extensions, remainder, ok := vector16(rest)
	if !ok || len(remainder) != 0 {
		return match
	}
	var found, http, http1, modern bool
	var serverName string
	for len(extensions) != 0 {
		if len(extensions) < 4 {
			return match
		}
		kind := binary.BigEndian.Uint16(extensions[:2])
		var value []byte
		value, extensions, ok = vector16(extensions[2:])
		if !ok {
			return match
		}
		switch kind {
		case 0:
			if !fromServer {
				list, extra, ok := vector16(value)
				if !ok || len(extra) != 0 {
					return match
				}
				for len(list) > 0 {
					if len(list) < 3 {
						return match
					}
					nameType := list[0]
					name, remaining, ok := vector16(list[1:])
					if !ok {
						return match
					}
					if nameType == 0 {
						if serverName != "" {
							return match
						}
						normalized, err := HostPattern(string(name), false)
						if err != nil || bytes.Contains(name, []byte("*")) {
							return match
						}
						serverName = normalized
					}
					list = remaining
				}
			}
		case 43:
			modern = modern || (fromServer && !bytes.Equal(value, []byte{3, 3}))
		case 16:
			if found {
				return match
			}
			found = true
			list, extra, valid := vector16(value)
			if !valid || len(extra) != 0 {
				return match
			}
			var count int
			for len(list) > 0 {
				nameLen := int(list[0])
				if nameLen == 0 || len(list) <= nameLen {
					return match
				}
				name := list[1 : 1+nameLen]
				http1 = http1 || bytes.Equal(name, []byte("http/1.1"))
				http = http || bytes.Equal(name, []byte("h2")) || http1
				count++
				list = list[1+nameLen:]
			}
			if fromServer && count != 1 {
				return match
			}
		}
	}
	if http && fromServer && !modern && hello[1] == 3 {
		return Match{Protocol: "https", Evidence: "HTTP negotiated in TLS ServerHello"}
	}
	if http && !fromServer {
		match.HTTPALPN = true
		match.HTTP1ALPN = http1
		match.ServerName = serverName
	}
	return match
}

func skipVector8(data []byte) ([]byte, bool) {
	if len(data) == 0 || len(data) <= int(data[0]) {
		return nil, false
	}
	return data[1+int(data[0]):], true
}

func vector16(data []byte) (value, rest []byte, ok bool) {
	if len(data) < 2 {
		return nil, nil, false
	}
	size := int(binary.BigEndian.Uint16(data))
	if len(data)-2 < size {
		return nil, nil, false
	}
	return data[2 : 2+size], data[2+size:], true
}
