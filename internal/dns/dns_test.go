// Copyright (c) 2024 Elisamuel Resto Donate <sam@samresto.dev>
// SPDX-License-Identifier: MIT

package dns

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

// makeHeader builds a 12-byte DNS query header for test wire packets.
func makeHeader(id, flags, qdCount uint16) []byte {
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], flags)
	binary.BigEndian.PutUint16(hdr[4:6], qdCount)
	return hdr
}

func TestParseMessageCompressionSafety(t *testing.T) {
	tests := []struct {
		name string
		pkt  []byte
	}{
		{
			name: "self-loop pointer at offset 12",
			pkt: append(
				makeHeader(0x1234, 0x0100, 1),
				0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01,
			),
		},
		{
			name: "two-node cycle",
			pkt: append(
				makeHeader(0x1234, 0x0100, 1),
				0xc0, 0x0e, // offset 12 -> 14
				0xc0, 0x0c, // offset 14 -> 12
				0x00, 0x01, 0x00, 0x01,
			),
		},
		{
			name: "label then backward cycle",
			pkt: append(
				makeHeader(0x1234, 0x0100, 1),
				0x03, 'a', 'b', 'c', 0xc0, 0x0c,
				0x00, 0x01, 0x00, 0x01,
			),
		},
		{
			name: "out-of-bounds pointer",
			pkt: append(
				makeHeader(0x1234, 0x0100, 1),
				0xc0, 0xff, 0x00, 0x01, 0x00, 0x01,
			),
		},
		{
			name: "truncated pointer",
			pkt: append(
				makeHeader(0x1234, 0x0100, 1),
				0xc0,
			),
		},
		{
			name: "invalid reserved label bits",
			pkt: append(
				makeHeader(0x1234, 0x0100, 1),
				0x40, 'a', 0x00, 0x00, 0x01, 0x00, 0x01,
			),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseMessage(tc.pkt); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestParseMessageValidCompressionAndRootPointer(t *testing.T) {
	// Q1 at offset 12: "example.com." (len 13, ends at 25) + QTYPE A + QCLASS IN (ends at 29)
	// Q2 at offset 29: "www" + pointer to offset 12 ("example.com.") + QTYPE AAAA + QCLASS IN
	pkt := makeHeader(0xabcd, 0x0100, 2)
	pkt = append(pkt,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		3, 'c', 'o', 'm',
		0,
		0, QueryTypeA, 0, ClassIN,
	)
	pkt = append(pkt,
		3, 'w', 'w', 'w',
		0xc0, 0x0c,
		0, QueryTypeAAAA, 0, ClassIN,
	)

	msg, err := ParseMessage(pkt)
	if err != nil {
		t.Fatalf("ParseMessage failed: %v", err)
	}
	if len(msg.Questions) != 2 {
		t.Fatalf("expected 2 questions, got %d", len(msg.Questions))
	}
	if msg.Questions[0].Name != "example.com." || msg.Questions[0].Type != QueryTypeA {
		t.Errorf("unexpected Q1: %+v", msg.Questions[0])
	}
	if msg.Questions[1].Name != "www.example.com." || msg.Questions[1].Type != QueryTypeAAAA {
		t.Errorf("unexpected Q2: %+v", msg.Questions[1])
	}

	// Root pointer test: label "www" followed by pointer to 0x00 at offset 12.
	rootPkt := makeHeader(0x0001, 0x0100, 2)
	rootPkt = append(rootPkt,
		0, // offset 12: root label
		0, QueryTypeNS, 0, ClassIN,
		3, 'w', 'w', 'w',
		0xc0, 0x0c, // pointer to root 0x00 at offset 12
		0, QueryTypeA, 0, ClassIN,
	)

	rootMsg, err := ParseMessage(rootPkt)
	if err != nil {
		t.Fatalf("ParseMessage root pointer failed: %v", err)
	}
	if rootMsg.Questions[0].Name != "" {
		t.Errorf("expected empty root name, got %q", rootMsg.Questions[0].Name)
	}
	if rootMsg.Questions[1].Name != "www." {
		t.Errorf("expected %q (no double dot), got %q", "www.", rootMsg.Questions[1].Name)
	}
}

func TestParseMessageTruncationAndMaxLength(t *testing.T) {
	t.Run("message shorter than header", func(t *testing.T) {
		if _, err := ParseMessage([]byte{1, 2, 3}); err == nil {
			t.Fatal("expected error for short message")
		}
	})

	t.Run("truncated name without null terminator", func(t *testing.T) {
		pkt := append(makeHeader(1, 0, 1), 3, 'w', 'w', 'w')
		if _, err := ParseMessage(pkt); err == nil {
			t.Fatal("expected error for unterminated name")
		}
	})

	t.Run("truncated label", func(t *testing.T) {
		pkt := append(makeHeader(1, 0, 1), 5, 'w', 'w', 'w')
		if _, err := ParseMessage(pkt); err == nil {
			t.Fatal("expected error for truncated label")
		}
	})

	t.Run("truncated question fields", func(t *testing.T) {
		pkt := append(makeHeader(1, 0, 1), 3, 'w', 'w', 'w', 0, 0x00, 0x01)
		if _, err := ParseMessage(pkt); err == nil {
			t.Fatal("expected error for truncated question")
		}
	})

	t.Run("name exceeding 255 wire bytes", func(t *testing.T) {
		// 4 labels of 63 bytes + 1 root byte = 257 wire bytes (> 255).
		pkt := makeHeader(1, 0, 1)
		label := bytes.Repeat([]byte{'a'}, 63)
		for range 4 {
			pkt = append(pkt, 63)
			pkt = append(pkt, label...)
		}
		pkt = append(pkt, 0, 0, QueryTypeA, 0, ClassIN)
		if _, err := ParseMessage(pkt); err == nil {
			t.Fatal("expected error for name exceeding 255 wire bytes")
		}
	})
}

func TestBuildResponseHeaderAndQuestionFidelity(t *testing.T) {
	for _, rd := range []bool{false, true} {
		req := Header{
			ID: 0x4242,
			RD: rd,
		}
		questions := []Question{
			{Name: "1.0.0.127.zen.example.", Type: QueryTypeA, Class: 3}, // Chaos class to verify preservation
		}
		answers := []ResourceRecord{
			{
				Name:  "1.0.0.127.zen.example.",
				Type:  QueryTypeA,
				Class: ClassIN,
				TTL:   300,
				Data:  EncodeA(net.ParseIP("127.0.0.2")),
			},
		}

		wire := BuildResponse(req, questions, answers, RCodeNoError)
		parsed, err := ParseMessage(wire)
		if err != nil {
			t.Fatalf("ParseMessage(BuildResponse) failed: %v", err)
		}

		if parsed.Header.ID != 0x4242 {
			t.Errorf("ID = %#x, want 0x4242", parsed.Header.ID)
		}
		if !parsed.Header.QR || !parsed.Header.AA {
			t.Errorf("expected QR=true AA=true, got QR=%v AA=%v", parsed.Header.QR, parsed.Header.AA)
		}
		if parsed.Header.RD != rd {
			t.Errorf("RD = %v, want %v", parsed.Header.RD, rd)
		}
		if parsed.Header.TC {
			t.Errorf("unexpected TC=true on small response")
		}
		if parsed.Header.RCode != RCodeNoError {
			t.Errorf("RCode = %d, want %d", parsed.Header.RCode, RCodeNoError)
		}
		if parsed.Header.QDCount != 1 || parsed.Header.ANCount != 1 {
			t.Errorf("counts = (QD=%d, AN=%d), want (1, 1)", parsed.Header.QDCount, parsed.Header.ANCount)
		}
		if len(parsed.Questions) != 1 || parsed.Questions[0].Class != 3 {
			t.Errorf("question class not preserved: %+v", parsed.Questions)
		}
	}

	// Verify non-zero RCode propagation.
	nxWire := BuildResponse(Header{ID: 0x9999, RD: true}, nil, nil, RCodeNameErr)
	nxParsed, err := ParseMessage(nxWire)
	if err != nil {
		t.Fatalf("ParseMessage failed: %v", err)
	}
	if nxParsed.Header.RCode != RCodeNameErr {
		t.Errorf("RCode = %d, want %d", nxParsed.Header.RCode, RCodeNameErr)
	}
}

func TestBuildResponseTruncatesAt512Bytes(t *testing.T) {
	req := Header{ID: 0x5120, RD: true}
	questions := []Question{{Name: "test.rbl.example.", Type: QueryTypeTXT, Class: ClassIN}}

	// Build 10 TXT answers of ~80 bytes each (~800 bytes total > 512).
	txtData := EncodeTXT(strings.Repeat("x", 60))
	answers := make([]ResourceRecord, 10)
	for i := range answers {
		answers[i] = ResourceRecord{
			Name:  "test.rbl.example.",
			Type:  QueryTypeTXT,
			Class: ClassIN,
			TTL:   60,
			Data:  txtData,
		}
	}

	wire := BuildResponse(req, questions, answers, RCodeNoError)
	if len(wire) > maxUDPMessageSize {
		t.Fatalf("response size %d exceeds 512 bytes", len(wire))
	}

	parsed, err := ParseMessage(wire)
	if err != nil {
		t.Fatalf("ParseMessage failed: %v", err)
	}
	if !parsed.Header.TC {
		t.Error("expected TC=true when answers exceed 512 bytes")
	}
	if parsed.Header.ANCount == 0 || int(parsed.Header.ANCount) >= len(answers) {
		t.Errorf("expected partial ANCount in (0, %d), got %d", len(answers), parsed.Header.ANCount)
	}
}

func TestEncodeTXT(t *testing.T) {
	t.Run("empty string", func(t *testing.T) {
		got := EncodeTXT("")
		if !bytes.Equal(got, []byte{0}) {
			t.Fatalf("EncodeTXT(\"\") = %v, want [0]", got)
		}
	})

	t.Run("short string", func(t *testing.T) {
		got := EncodeTXT("blocked")
		want := append([]byte{7}, "blocked"...)
		if !bytes.Equal(got, want) {
			t.Fatalf("EncodeTXT = %v, want %v", got, want)
		}
	})

	t.Run("exact 255 bytes", func(t *testing.T) {
		in := strings.Repeat("a", 255)
		got := EncodeTXT(in)
		if len(got) != 256 || got[0] != 255 || string(got[1:]) != in {
			t.Fatalf("unexpected 255-byte encoding: len=%d first=%d", len(got), got[0])
		}
	})

	t.Run("multi-chunk >255 bytes", func(t *testing.T) {
		in := strings.Repeat("a", 255) + strings.Repeat("b", 255) + "tail"
		got := EncodeTXT(in)

		// Decode chunks and verify each chunk <= 255 and reassembles identically.
		var reassembled strings.Builder
		chunks := 0
		for i := 0; i < len(got); {
			n := int(got[i])
			i++
			if i+n > len(got) {
				t.Fatalf("truncated chunk at offset %d", i)
			}
			reassembled.Write(got[i : i+n])
			i += n
			chunks++
		}
		if chunks != 3 {
			t.Fatalf("expected 3 chunks, got %d", chunks)
		}
		if reassembled.String() != in {
			t.Fatalf("reassembled TXT mismatch")
		}
	})
}

func TestRecordEncoders(t *testing.T) {
	t.Run("EncodeA", func(t *testing.T) {
		if got := EncodeA(net.ParseIP("127.0.0.2")); !bytes.Equal(got, []byte{127, 0, 0, 2}) {
			t.Errorf("EncodeA(127.0.0.2) = %v", got)
		}
		if got := EncodeA(net.ParseIP("2001:db8::1")); got != nil {
			t.Errorf("EncodeA(IPv6) = %v, want nil", got)
		}
		if got := EncodeA(nil); got != nil {
			t.Errorf("EncodeA(nil) = %v, want nil", got)
		}
	})

	t.Run("EncodeAAAA", func(t *testing.T) {
		ip6 := net.ParseIP("2001:db8::1")
		if got := EncodeAAAA(ip6); len(got) != 16 || !bytes.Equal(got, ip6.To16()) {
			t.Errorf("EncodeAAAA(2001:db8::1) = %v", got)
		}
		if got := EncodeAAAA(net.ParseIP("192.0.2.1")); got != nil {
			t.Errorf("EncodeAAAA(IPv4) = %v, want nil", got)
		}
		if got := EncodeAAAA(net.ParseIP("::ffff:192.0.2.1")); got != nil {
			t.Errorf("EncodeAAAA(IPv4-mapped) = %v, want nil", got)
		}
		if got := EncodeAAAA(nil); got != nil {
			t.Errorf("EncodeAAAA(nil) = %v, want nil", got)
		}
	})

	t.Run("EncodeMX", func(t *testing.T) {
		got, err := EncodeMX(10, "mail.example.com.")
		if err != nil {
			t.Fatalf("EncodeMX failed: %v", err)
		}
		if pref := binary.BigEndian.Uint16(got[0:2]); pref != 10 {
			t.Errorf("preference = %d, want 10", pref)
		}
		name, end, err := parseName(got, 2)
		if err != nil || name != "mail.example.com." || end != len(got) {
			t.Errorf("parsed MX exchange = (%q, %d, %v), want (%q, %d, nil)", name, end, err, "mail.example.com.", len(got))
		}
	})

	t.Run("EncodeSOA", func(t *testing.T) {
		got, err := EncodeSOA("ns1.example.com.", "hostmaster.example.com.", 2026010101, 3600, 600, 86400, 300)
		if err != nil {
			t.Fatalf("EncodeSOA failed: %v", err)
		}
		mname, pos, err := parseName(got, 0)
		if err != nil || mname != "ns1.example.com." {
			t.Fatalf("mname = (%q, %v), want ns1.example.com.", mname, err)
		}
		rname, pos, err := parseName(got, pos)
		if err != nil || rname != "hostmaster.example.com." {
			t.Fatalf("rname = (%q, %v), want hostmaster.example.com.", rname, err)
		}
		if len(got)-pos != 20 {
			t.Fatalf("remaining SOA timers = %d bytes, want 20", len(got)-pos)
		}
		wantTimers := []uint32{2026010101, 3600, 600, 86400, 300}
		for i, want := range wantTimers {
			if gotVal := binary.BigEndian.Uint32(got[pos+i*4 : pos+(i+1)*4]); gotVal != want {
				t.Errorf("SOA timer[%d] = %d, want %d", i, gotVal, want)
			}
		}
	})

	t.Run("EncodeName errors", func(t *testing.T) {
		if _, err := EncodeName(strings.Repeat("a", 64) + ".com"); err == nil {
			t.Error("expected error for >63-byte label")
		}
		if _, err := EncodeName("a..b.com"); err == nil {
			t.Error("expected error for empty interior label")
		}
		// 4 labels of 63 bytes + root = 257 wire bytes > 255
		longName := strings.Join([]string{
			strings.Repeat("a", 63),
			strings.Repeat("b", 63),
			strings.Repeat("c", 63),
			strings.Repeat("d", 63),
		}, ".")
		if _, err := EncodeName(longName); err == nil {
			t.Error("expected error for >255 wire-byte name")
		}
	})
}
