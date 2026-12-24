// Package protocol decodes bounded observations independently of forwarding.
package protocol

import (
	"encoding/binary"

	"golang.org/x/net/dns/dnsmessage"
)

// MaxDNSObservation bounds the bytes copied to the recording queue. Only
// header fields and the first question's type are retained, without names.
const MaxDNSObservation = 1024

type DNS struct {
	ID        uint16 `json:"id"`
	Response  bool   `json:"response"`
	Opcode    uint16 `json:"opcode"`
	RCode     string `json:"rcode,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	Type      string `json:"type,omitempty"`
}

func DecodeDNS(message []byte) *DNS {
	// Be conservative when using DNS as protocol evidence. Require one valid
	// question and bounded resource sections before recognizing a message.
	if len(message) < 12 || binary.BigEndian.Uint16(message[4:6]) != 1 || message[3]&0x40 != 0 {
		return nil
	}
	records := int(binary.BigEndian.Uint16(message[6:8])) +
		int(binary.BigEndian.Uint16(message[8:10])) + int(binary.BigEndian.Uint16(message[10:12]))
	if records > 32 {
		return nil
	}
	var p dnsmessage.Parser
	header, err := p.Start(message)
	if err != nil {
		return nil
	}
	result := &DNS{
		ID: header.ID, Response: header.Response, Opcode: uint16(header.OpCode),
		Truncated: header.Truncated,
	}
	if header.Response {
		result.RCode = header.RCode.String()
	}
	question, err := p.Question()
	if err != nil || question.Class == 0 || question.Type == 0 {
		return nil
	}
	if p.SkipAllQuestions() != nil || p.SkipAllAnswers() != nil ||
		p.SkipAllAuthorities() != nil || p.SkipAllAdditionals() != nil {
		return nil
	}
	result.Type = question.Type.String()
	return result
}
