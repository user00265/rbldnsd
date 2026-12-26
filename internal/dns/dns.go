// Copyright (c) 2024 Elisamuel Resto Donate <sam@samresto.dev>
// SPDX-License-Identifier: MIT

// Package dns implements DNS protocol message parsing and encoding.
// It supports query parsing, response building, and encoding of
// common resource record types (A, AAAA, NS, SOA, TXT, MX).
package dns

import (
	"encoding/binary"
	"errors"
	"net"
	"strings"
)

const (
	QueryTypeA    = 1
	QueryTypeNS   = 2
	QueryTypeSOA  = 6
	QueryTypeMX   = 15
	QueryTypeTXT  = 16
	QueryTypeAAAA = 28
	QueryTypeANY  = 255

	ClassIN = 1

	RCodeNoError  = 0
	RCodeFormErr  = 1
	RCodeServFail = 2
	RCodeNameErr  = 3
	RCodeNotImp   = 4
	RCodeRefused  = 5

	maxUDPMessageSize = 512
	maxWireNameLength = 255
	maxLabelLength    = 63
)

// Header represents a DNS message header.
type Header struct {
	ID      uint16
	QR      bool   // 0 = question, 1 = response
	OpCode  uint8  // 0 = query
	AA      bool   // authoritative answer
	TC      bool   // truncated
	RD      bool   // recursion desired
	RA      bool   // recursion available
	RCode   uint8  // response code
	QDCount uint16 // question count
	ANCount uint16 // answer count
	NSCount uint16 // nameserver count
	ARCount uint16 // additional records count
}

// Question represents a DNS question.
type Question struct {
	Name  string
	Type  uint16
	Class uint16
}

// ResourceRecord represents a DNS resource record.
type ResourceRecord struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	Data  []byte
}

// Message represents a complete DNS message.
type Message struct {
	Header    Header
	Questions []Question
	Answers   []ResourceRecord
}

// ParseMessage parses a DNS wire format message.
func ParseMessage(data []byte) (*Message, error) {
	if len(data) < 12 {
		return nil, errors.New("message too short")
	}

	msg := &Message{}

	// Parse header
	msg.Header.ID = binary.BigEndian.Uint16(data[0:2])
	flags := binary.BigEndian.Uint16(data[2:4])
	msg.Header.QR = (flags & 0x8000) != 0
	msg.Header.OpCode = uint8((flags >> 11) & 0x0F)
	msg.Header.AA = (flags & 0x0400) != 0
	msg.Header.TC = (flags & 0x0200) != 0
	msg.Header.RD = (flags & 0x0100) != 0
	msg.Header.RA = (flags & 0x0080) != 0
	msg.Header.RCode = uint8(flags & 0x000F)

	msg.Header.QDCount = binary.BigEndian.Uint16(data[4:6])
	msg.Header.ANCount = binary.BigEndian.Uint16(data[6:8])
	msg.Header.NSCount = binary.BigEndian.Uint16(data[8:10])
	msg.Header.ARCount = binary.BigEndian.Uint16(data[10:12])

	offset := 12

	// Parse questions
	for range msg.Header.QDCount {
		name, newOffset, err := parseName(data, offset)
		if err != nil {
			return nil, err
		}
		offset = newOffset

		if offset+4 > len(data) {
			return nil, errors.New("truncated question")
		}

		q := Question{
			Name:  name,
			Type:  binary.BigEndian.Uint16(data[offset : offset+2]),
			Class: binary.BigEndian.Uint16(data[offset+2 : offset+4]),
		}
		msg.Questions = append(msg.Questions, q)
		offset += 4
	}

	return msg, nil
}

// BuildResponse builds a DNS response message, preserving the request's ID and RD flag
// and enforcing the 512-byte classic UDP message size limit with TC truncation.
func BuildResponse(req Header, questions []Question, answers []ResourceRecord, rcode uint8) []byte {
	buf := make([]byte, 12, maxUDPMessageSize)

	flags := uint16(0x8400) // QR=1, AA=1
	if req.RD {
		flags |= 0x0100
	}
	flags |= uint16(rcode & 0x0F)

	binary.BigEndian.PutUint16(buf[0:2], req.ID)
	binary.BigEndian.PutUint16(buf[2:4], flags)

	// Questions
	var qdCount uint16
	for _, q := range questions {
		encoded, err := EncodeName(q.Name)
		if err != nil {
			continue
		}
		buf = append(buf, encoded...)
		buf = binary.BigEndian.AppendUint16(buf, q.Type)
		buf = binary.BigEndian.AppendUint16(buf, q.Class)
		qdCount++
	}

	// Answers
	var anCount uint16
	for _, rr := range answers {
		encoded, err := EncodeName(rr.Name)
		if err != nil {
			continue
		}
		rrSize := len(encoded) + 10 + len(rr.Data)
		if len(buf)+rrSize > maxUDPMessageSize {
			flags |= 0x0200 // TC=1
			break
		}
		buf = append(buf, encoded...)
		buf = binary.BigEndian.AppendUint16(buf, rr.Type)
		buf = binary.BigEndian.AppendUint16(buf, rr.Class)
		buf = binary.BigEndian.AppendUint32(buf, rr.TTL)
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(rr.Data)))
		buf = append(buf, rr.Data...)
		anCount++
	}

	binary.BigEndian.PutUint16(buf[2:4], flags)
	binary.BigEndian.PutUint16(buf[4:6], qdCount)
	binary.BigEndian.PutUint16(buf[6:8], anCount)

	return buf
}

// parseName parses a DNS domain name from wire format, safely handling label compression.
func parseName(data []byte, offset int) (string, int, error) {
	var labels []string
	var visited map[int]struct{}
	var endOffset int
	jumped := false
	terminated := false
	wireLen := 0

	for offset < len(data) {
		length := int(data[offset])

		if length == 0 {
			offset++
			if !jumped {
				endOffset = offset
			}
			terminated = true
			break
		}

		if (length & 0xc0) == 0xc0 {
			ptrOffset := offset
			if offset+1 >= len(data) {
				return "", 0, errors.New("truncated pointer")
			}
			ptr := ((length & 0x3f) << 8) | int(data[offset+1])
			offset += 2

			if !jumped {
				endOffset = offset
				jumped = true
			}

			if ptr >= len(data) {
				return "", 0, errors.New("compression pointer out of bounds")
			}

			if visited == nil {
				visited = make(map[int]struct{})
			}
			if _, seen := visited[ptrOffset]; seen {
				return "", 0, errors.New("compression pointer loop")
			}
			visited[ptrOffset] = struct{}{}
			if _, seen := visited[ptr]; seen {
				return "", 0, errors.New("compression pointer loop")
			}

			offset = ptr
			continue
		}

		if (length & 0xc0) != 0 {
			return "", 0, errors.New("invalid label")
		}

		offset++
		if offset+length > len(data) {
			return "", 0, errors.New("truncated label")
		}

		// Account for length octet + label bytes + eventual root 0x00 terminator.
		if wireLen+1+length+1 > maxWireNameLength {
			return "", 0, errors.New("name exceeds maximum length")
		}
		wireLen += 1 + length

		labels = append(labels, string(data[offset:offset+length]))
		offset += length
	}

	if !terminated {
		return "", 0, errors.New("truncated name")
	}

	if len(labels) == 0 {
		return "", endOffset, nil
	}

	return strings.Join(labels, ".") + ".", endOffset, nil
}

// EncodeName encodes a domain name to DNS wire format.
func EncodeName(name string) ([]byte, error) {
	if name == "" || name == "." {
		return []byte{0}, nil
	}

	trimmed := strings.TrimSuffix(name, ".")
	labels := strings.Split(trimmed, ".")
	buf := make([]byte, 0, len(trimmed)+2)

	for _, label := range labels {
		if label == "" {
			return nil, errors.New("empty label")
		}
		if len(label) > maxLabelLength {
			return nil, errors.New("label too long")
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0)

	if len(buf) > maxWireNameLength {
		return nil, errors.New("name exceeds maximum length")
	}

	return buf, nil
}

// EncodeA encodes an A record (IPv4 address).
func EncodeA(ip net.IP) []byte {
	if ip4 := ip.To4(); ip4 != nil {
		return ip4
	}
	return nil
}

// EncodeAAAA encodes an AAAA record (IPv6 address), rejecting IPv4 and IPv4-mapped addresses.
func EncodeAAAA(ip net.IP) []byte {
	if ip16 := ip.To16(); ip16 != nil {
		if ip.To4() == nil {
			return ip16
		}
	}
	return nil
}

// EncodeTXT encodes a TXT record as one or more RFC 1035 character-strings (<=255 bytes each).
func EncodeTXT(text string) []byte {
	if text == "" {
		return []byte{0}
	}

	chunks := (len(text) + 254) / 255
	buf := make([]byte, 0, len(text)+chunks)
	for text != "" {
		chunkLen := min(len(text), 255)
		buf = append(buf, byte(chunkLen))
		buf = append(buf, text[:chunkLen]...)
		text = text[chunkLen:]
	}
	return buf
}

// EncodeMX encodes an MX record.
func EncodeMX(preference uint16, exchange string) ([]byte, error) {
	encoded, err := EncodeName(exchange)
	if err != nil {
		return nil, err
	}

	buf := make([]byte, 2+len(encoded))
	binary.BigEndian.PutUint16(buf[0:2], preference)
	copy(buf[2:], encoded)

	return buf, nil
}

// EncodeSOA encodes an SOA record.
func EncodeSOA(mname, rname string, serial, refresh, retry, expire, minimum uint32) ([]byte, error) {
	mnameEnc, err := EncodeName(mname)
	if err != nil {
		return nil, err
	}

	rnameEnc, err := EncodeName(rname)
	if err != nil {
		return nil, err
	}

	buf := make([]byte, len(mnameEnc)+len(rnameEnc)+20)
	pos := copy(buf, mnameEnc)
	pos += copy(buf[pos:], rnameEnc)

	binary.BigEndian.PutUint32(buf[pos:pos+4], serial)
	binary.BigEndian.PutUint32(buf[pos+4:pos+8], refresh)
	binary.BigEndian.PutUint32(buf[pos+8:pos+12], retry)
	binary.BigEndian.PutUint32(buf[pos+12:pos+16], expire)
	binary.BigEndian.PutUint32(buf[pos+16:pos+20], minimum)

	return buf, nil
}
