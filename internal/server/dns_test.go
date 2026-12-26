// Copyright (c) 2024 Elisamuel Resto Donate <sam@samresto.dev>
// SPDX-License-Identifier: MIT

package server

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/user00265/rbldnsd/internal/config"
	"github.com/user00265/rbldnsd/internal/dns"
)

func startTestServer(t *testing.T, cfg *config.Config) (*Server, net.Addr) {
	t.Helper()

	srv := &Server{
		Config: cfg,
		Ready:  make(chan struct{}),
	}
	if err := srv.Init(t.Context()); err != nil {
		t.Fatalf("Init() failed: %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()

	select {
	case <-srv.Ready:
	case err := <-errCh:
		t.Fatalf("ListenAndServe() exited early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for server to become ready")
	}

	t.Cleanup(func() {
		srv.Shutdown()
		if err := <-errCh; err != nil {
			t.Errorf("ListenAndServe() returned error: %v", err)
		}
	})

	addr := srv.LocalAddr()
	if addr == nil {
		t.Fatal("LocalAddr() returned nil after Ready closed")
	}
	return srv, addr
}

func buildDNSQuery(t *testing.T, id uint16, name string, qtype uint16, opcode uint8, rd bool) []byte {
	t.Helper()

	encodedName, err := dns.EncodeName(name)
	if err != nil {
		t.Fatalf("EncodeName(%q) failed: %v", name, err)
	}

	flags := uint16(opcode&0x0F) << 11
	if rd {
		flags |= 0x0100
	}

	buf := make([]byte, 12, 12+len(encodedName)+4)
	binary.BigEndian.PutUint16(buf[0:2], id)
	binary.BigEndian.PutUint16(buf[2:4], flags)
	binary.BigEndian.PutUint16(buf[4:6], 1) // QDCount = 1
	buf = append(buf, encodedName...)
	buf = binary.BigEndian.AppendUint16(buf, qtype)
	buf = binary.BigEndian.AppendUint16(buf, dns.ClassIN)
	return buf
}

func sendRawDNSQuery(t *testing.T, addr net.Addr, query []byte) (*dns.Message, []dns.ResourceRecord) {
	t.Helper()

	conn, err := net.Dial("udp", addr.String())
	if err != nil {
		t.Fatalf("net.Dial(udp, %s) failed: %v", addr, err)
	}
	defer func() { _ = conn.Close() }()

	if deadlineErr := conn.SetDeadline(time.Now().Add(3 * time.Second)); deadlineErr != nil {
		t.Fatalf("SetDeadline failed: %v", deadlineErr)
	}

	if _, writeErr := conn.Write(query); writeErr != nil {
		t.Fatalf("Write query failed: %v", writeErr)
	}

	resp := make([]byte, 4096)
	n, err := conn.Read(resp)
	if err != nil {
		t.Fatalf("Read response failed: %v", err)
	}
	raw := resp[:n]

	msg, err := dns.ParseMessage(raw)
	if err != nil {
		t.Fatalf("ParseMessage failed: %v", err)
	}

	answers := parseAnswerRRs(t, raw, msg.Header.QDCount, msg.Header.ANCount)
	return msg, answers
}

func sendDNSQuery(t *testing.T, addr net.Addr, name string, qtype uint16) (*dns.Message, []dns.ResourceRecord) {
	t.Helper()
	query := buildDNSQuery(t, 0x1234, name, qtype, 0, true)
	return sendRawDNSQuery(t, addr, query)
}

func skipWireName(t *testing.T, data []byte, offset int) int {
	t.Helper()
	for offset < len(data) {
		length := int(data[offset])
		if length == 0 {
			return offset + 1
		}
		if (length & 0xC0) == 0xC0 {
			return offset + 2
		}
		offset += 1 + length
	}
	t.Fatalf("truncated wire name at offset %d", offset)
	return offset
}

func parseWireName(t *testing.T, data []byte, offset int) (string, int) {
	t.Helper()
	var labels []string
	for offset < len(data) {
		length := int(data[offset])
		if length == 0 {
			offset++
			return strings.Join(labels, ".") + ".", offset
		}
		offset++
		labels = append(labels, string(data[offset:offset+length]))
		offset += length
	}
	t.Fatalf("truncated wire name at offset %d", offset)
	return "", offset
}

func parseAnswerRRs(t *testing.T, data []byte, qdCount, anCount uint16) []dns.ResourceRecord {
	t.Helper()
	offset := 12
	for range qdCount {
		offset = skipWireName(t, data, offset)
		offset += 4 // qtype + qclass
	}

	answers := make([]dns.ResourceRecord, 0, anCount)
	for range anCount {
		name, next := parseWireName(t, data, offset)
		offset = next
		if offset+10 > len(data) {
			t.Fatalf("truncated answer header at offset %d", offset)
		}
		rrType := binary.BigEndian.Uint16(data[offset : offset+2])
		rrClass := binary.BigEndian.Uint16(data[offset+2 : offset+4])
		rrTTL := binary.BigEndian.Uint32(data[offset+4 : offset+8])
		rdLen := int(binary.BigEndian.Uint16(data[offset+8 : offset+10]))
		offset += 10
		if offset+rdLen > len(data) {
			t.Fatalf("truncated answer rdata at offset %d", offset)
		}
		rdata := make([]byte, rdLen)
		copy(rdata, data[offset:offset+rdLen])
		offset += rdLen

		answers = append(answers, dns.ResourceRecord{
			Name:  name,
			Type:  rrType,
			Class: rrClass,
			TTL:   rrTTL,
			Data:  rdata,
		})
	}
	return answers
}

func decodeTXT(t *testing.T, rdata []byte) string {
	t.Helper()
	var sb strings.Builder
	for i := 0; i < len(rdata); {
		n := int(rdata[i])
		i++
		if i+n > len(rdata) {
			t.Fatalf("truncated TXT rdata")
		}
		sb.Write(rdata[i : i+n])
		i += n
	}
	return sb.String()
}

func TestEndToEndQueryTypes(t *testing.T) {
	tmpDir := t.TempDir()

	rblPath := filepath.Join(tmpDir, "rbl.txt")
	rblContent := ":127.0.0.2:Listed $ on test RBL\n192.0.2.1\n"
	if err := os.WriteFile(rblPath, []byte(rblContent), 0o600); err != nil {
		t.Fatalf("failed to write rbl zone: %v", err)
	}

	genPath := filepath.Join(tmpDir, "generic.txt")
	genContent := `host 300 IN A 192.0.2.10
host 300 IN AAAA 2001:db8::10
host 300 IN TXT "v=spf1 -all"
host 300 IN MX 10 mail.example.test.
`
	if err := os.WriteFile(genPath, []byte(genContent), 0o600); err != nil {
		t.Fatalf("failed to write generic zone: %v", err)
	}

	cfg := &config.Config{
		Server: config.ServerConfig{
			Bind:        "127.0.0.1:0",
			ReadTimeout: 1,
		},
		Zones: []config.ZoneConfig{
			{
				Name:  "bl.test",
				Type:  "ip4trie",
				Files: []string{rblPath},
				NS:    []string{"ns1.bl.test", "ns2.bl.test"},
				SOA: config.SOAConfig{
					MName:   "ns1.bl.test",
					RName:   "hostmaster.bl.test",
					Serial:  2026010101,
					Refresh: 3600,
					Retry:   600,
					Expire:  86400,
					Minimum: 300,
				},
			},
			{
				Name:  "example.test",
				Type:  "generic",
				Files: []string{genPath},
			},
		},
	}

	_, addr := startTestServer(t, cfg)

	t.Run("RBL A record", func(t *testing.T) {
		msg, answers := sendDNSQuery(t, addr, "1.2.0.192.bl.test.", dns.QueryTypeA)
		if msg.Header.RCode != dns.RCodeNoError {
			t.Fatalf("expected NOERROR, got %d", msg.Header.RCode)
		}
		if !msg.Header.QR || !msg.Header.AA || !msg.Header.RD {
			t.Fatalf("unexpected header flags: QR=%v AA=%v RD=%v", msg.Header.QR, msg.Header.AA, msg.Header.RD)
		}
		if len(answers) != 1 {
			t.Fatalf("expected 1 A answer, got %d", len(answers))
		}
		if got := net.IP(answers[0].Data).String(); got != "127.0.0.2" {
			t.Fatalf("expected 127.0.0.2, got %s", got)
		}
	})

	t.Run("RBL TXT record", func(t *testing.T) {
		msg, answers := sendDNSQuery(t, addr, "1.2.0.192.bl.test.", dns.QueryTypeTXT)
		if msg.Header.RCode != dns.RCodeNoError {
			t.Fatalf("expected NOERROR, got %d", msg.Header.RCode)
		}
		if len(answers) != 1 {
			t.Fatalf("expected 1 TXT answer, got %d", len(answers))
		}
		if got := decodeTXT(t, answers[0].Data); got != "Listed 192.0.2.1 on test RBL" {
			t.Fatalf("unexpected TXT value: %q", got)
		}
	})

	t.Run("Generic AAAA record", func(t *testing.T) {
		msg, answers := sendDNSQuery(t, addr, "host.example.test.", dns.QueryTypeAAAA)
		if msg.Header.RCode != dns.RCodeNoError {
			t.Fatalf("expected NOERROR, got %d", msg.Header.RCode)
		}
		if len(answers) != 1 {
			t.Fatalf("expected 1 AAAA answer, got %d", len(answers))
		}
		if got := net.IP(answers[0].Data).String(); got != "2001:db8::10" {
			t.Fatalf("expected 2001:db8::10, got %s", got)
		}
	})

	t.Run("Generic MX record", func(t *testing.T) {
		msg, answers := sendDNSQuery(t, addr, "host.example.test.", dns.QueryTypeMX)
		if msg.Header.RCode != dns.RCodeNoError {
			t.Fatalf("expected NOERROR, got %d", msg.Header.RCode)
		}
		if len(answers) != 1 {
			t.Fatalf("expected 1 MX answer, got %d", len(answers))
		}
		pref := binary.BigEndian.Uint16(answers[0].Data[0:2])
		exchange, _ := parseWireName(t, answers[0].Data, 2)
		if pref != 10 || exchange != "mail.example.test." {
			t.Fatalf("expected MX 10 mail.example.test., got %d %s", pref, exchange)
		}
	})

	t.Run("Generic ANY record", func(t *testing.T) {
		msg, answers := sendDNSQuery(t, addr, "host.example.test.", dns.QueryTypeANY)
		if msg.Header.RCode != dns.RCodeNoError {
			t.Fatalf("expected NOERROR, got %d", msg.Header.RCode)
		}
		if len(answers) != 4 {
			t.Fatalf("expected 4 ANY answers (A, AAAA, TXT, MX), got %d", len(answers))
		}
	})

	t.Run("Zone apex NS", func(t *testing.T) {
		msg, answers := sendDNSQuery(t, addr, "bl.test.", dns.QueryTypeNS)
		if msg.Header.RCode != dns.RCodeNoError {
			t.Fatalf("expected NOERROR, got %d", msg.Header.RCode)
		}
		if len(answers) != 2 {
			t.Fatalf("expected 2 NS answers, got %d", len(answers))
		}
		ns1, _ := parseWireName(t, answers[0].Data, 0)
		ns2, _ := parseWireName(t, answers[1].Data, 0)
		if ns1 != "ns1.bl.test." || ns2 != "ns2.bl.test." {
			t.Fatalf("unexpected NS records: %s, %s", ns1, ns2)
		}
	})

	t.Run("Zone apex SOA", func(t *testing.T) {
		msg, answers := sendDNSQuery(t, addr, "bl.test.", dns.QueryTypeSOA)
		if msg.Header.RCode != dns.RCodeNoError {
			t.Fatalf("expected NOERROR, got %d", msg.Header.RCode)
		}
		if len(answers) != 1 {
			t.Fatalf("expected 1 SOA answer, got %d", len(answers))
		}
		mname, off := parseWireName(t, answers[0].Data, 0)
		rname, off := parseWireName(t, answers[0].Data, off)
		serial := binary.BigEndian.Uint32(answers[0].Data[off : off+4])
		if mname != "ns1.bl.test." || rname != "hostmaster.bl.test." || serial != 2026010101 {
			t.Fatalf("unexpected SOA: mname=%s rname=%s serial=%d", mname, rname, serial)
		}
	})
}

func TestNODATAvsNXDOMAIN(t *testing.T) {
	tmpDir := t.TempDir()

	zonePath := filepath.Join(tmpDir, "rbl.txt")
	if err := os.WriteFile(zonePath, []byte("192.0.2.1 127.0.0.2\n"), 0o600); err != nil {
		t.Fatalf("failed to write zone: %v", err)
	}

	cfg := &config.Config{
		Server: config.ServerConfig{Bind: "127.0.0.1:0"},
		Zones: []config.ZoneConfig{
			{
				Name:  "bl.test",
				Type:  "ip4trie",
				Files: []string{zonePath},
			},
		},
	}

	_, addr := startTestServer(t, cfg)

	// Listed IP queried for TXT when only A exists -> NODATA (NOERROR, 0 answers).
	msg, answers := sendDNSQuery(t, addr, "1.2.0.192.bl.test.", dns.QueryTypeTXT)
	if msg.Header.RCode != dns.RCodeNoError || len(answers) != 0 {
		t.Fatalf("expected NODATA (NOERROR, 0 answers) for TXT on A-only entry, got rcode=%d answers=%d", msg.Header.RCode, len(answers))
	}

	// Listed IP queried for AAAA -> NODATA (NOERROR, 0 answers).
	msg, answers = sendDNSQuery(t, addr, "1.2.0.192.bl.test.", dns.QueryTypeAAAA)
	if msg.Header.RCode != dns.RCodeNoError || len(answers) != 0 {
		t.Fatalf("expected NODATA (NOERROR, 0 answers) for AAAA on IPv4 entry, got rcode=%d answers=%d", msg.Header.RCode, len(answers))
	}

	// Zone apex queried for A (or unconfigured NS) -> NODATA (NOERROR, 0 answers).
	msg, answers = sendDNSQuery(t, addr, "bl.test.", dns.QueryTypeA)
	if msg.Header.RCode != dns.RCodeNoError || len(answers) != 0 {
		t.Fatalf("expected NODATA for apex A query, got rcode=%d answers=%d", msg.Header.RCode, len(answers))
	}
	msg, answers = sendDNSQuery(t, addr, "bl.test.", dns.QueryTypeNS)
	if msg.Header.RCode != dns.RCodeNoError || len(answers) != 0 {
		t.Fatalf("expected NODATA for unconfigured apex NS query, got rcode=%d answers=%d", msg.Header.RCode, len(answers))
	}

	// Unlisted IP in zone -> NXDOMAIN.
	msg, answers = sendDNSQuery(t, addr, "99.2.0.192.bl.test.", dns.QueryTypeA)
	if msg.Header.RCode != dns.RCodeNameErr || len(answers) != 0 {
		t.Fatalf("expected NXDOMAIN for unlisted IP, got rcode=%d answers=%d", msg.Header.RCode, len(answers))
	}

	// Unknown zone -> NXDOMAIN.
	msg, answers = sendDNSQuery(t, addr, "1.2.0.192.other.test.", dns.QueryTypeA)
	if msg.Header.RCode != dns.RCodeNameErr || len(answers) != 0 {
		t.Fatalf("expected NXDOMAIN for unknown zone, got rcode=%d answers=%d", msg.Header.RCode, len(answers))
	}
}

func TestNonQueryOpCodeNotImplemented(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Bind: "127.0.0.1:0"},
	}

	_, addr := startTestServer(t, cfg)

	query := buildDNSQuery(t, 0x4242, "example.test.", dns.QueryTypeA, 1, false)
	msg, answers := sendRawDNSQuery(t, addr, query)
	if msg.Header.RCode != dns.RCodeNotImp {
		t.Fatalf("expected NOTIMP (%d), got %d", dns.RCodeNotImp, msg.Header.RCode)
	}
	if len(answers) != 0 {
		t.Fatalf("expected 0 answers for NOTIMP, got %d", len(answers))
	}
	if msg.Header.RD {
		t.Fatal("expected RD=false to be preserved")
	}
}

func TestACLEnforcementAndValidation(t *testing.T) {
	tmpDir := t.TempDir()

	zonePath := filepath.Join(tmpDir, "rbl.txt")
	if err := os.WriteFile(zonePath, []byte("192.0.2.1 127.0.0.2\n"), 0o600); err != nil {
		t.Fatalf("failed to write zone: %v", err)
	}

	cfg := &config.Config{
		Server: config.ServerConfig{Bind: "127.0.0.1:0"},
		Zones: []config.ZoneConfig{
			{
				Name:  "denied.test",
				Type:  "ip4trie",
				Files: []string{zonePath},
				ACLRule: config.ACLRuleSet{
					Allow: []string{"192.0.2.0/24"},
				},
			},
			{
				Name:  "allowed.test",
				Type:  "ip4trie",
				Files: []string{zonePath},
				ACLRule: config.ACLRuleSet{
					Allow: []string{"127.0.0.0/8"},
				},
			},
			{
				Name:  "badacl.test",
				Type:  "ip4trie",
				Files: []string{zonePath},
				ACLRule: config.ACLRuleSet{
					Allow: []string{"not-a-valid-cidr"},
				},
			},
		},
	}

	srv, addr := startTestServer(t, cfg)

	// Client on 127.0.0.1 is denied on denied.test -> REFUSED.
	msg, answers := sendDNSQuery(t, addr, "1.2.0.192.denied.test.", dns.QueryTypeA)
	if msg.Header.RCode != dns.RCodeRefused || len(answers) != 0 {
		t.Fatalf("expected REFUSED (%d) for denied client, got rcode=%d answers=%d", dns.RCodeRefused, msg.Header.RCode, len(answers))
	}

	// Client on 127.0.0.1 is allowed on allowed.test -> NOERROR + 127.0.0.2.
	msg, answers = sendDNSQuery(t, addr, "1.2.0.192.allowed.test.", dns.QueryTypeA)
	if msg.Header.RCode != dns.RCodeNoError || len(answers) != 1 {
		t.Fatalf("expected NOERROR with 1 answer for allowed client, got rcode=%d answers=%d", msg.Header.RCode, len(answers))
	}

	// Zone with invalid ACL rule must fail to load.
	srv.zonesMu.RLock()
	_, loaded := srv.zones["badacl.test"]
	srv.zonesMu.RUnlock()
	if loaded {
		t.Fatal("expected zone with invalid ACL rule to fail loading")
	}

	// When ConfigPath is set and the only zone has an invalid ACL, Init must return an error.
	cfgPath := filepath.Join(tmpDir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("server:\n  bind: 127.0.0.1:0\n"), 0o600); err != nil {
		t.Fatalf("failed to write dummy config: %v", err)
	}
	badSrv := &Server{
		ConfigPath: cfgPath,
		Config: &config.Config{
			Server: config.ServerConfig{Bind: "127.0.0.1:0"},
			Zones: []config.ZoneConfig{
				{
					Name:  "badacl.test",
					Type:  "ip4trie",
					Files: []string{zonePath},
					ACLRule: config.ACLRuleSet{
						Allow: []string{"invalid-ip"},
					},
				},
			},
		},
	}
	if err := badSrv.Init(t.Context()); err == nil {
		badSrv.Shutdown()
		t.Fatal("expected Init to fail when all zones fail due to invalid ACL")
	}
}

func TestCaseInsensitiveAndLabelBoundary(t *testing.T) {
	tmpDir := t.TempDir()

	zonePath := filepath.Join(tmpDir, "rbl.txt")
	if err := os.WriteFile(zonePath, []byte("192.0.2.1 127.0.0.2\n"), 0o600); err != nil {
		t.Fatalf("failed to write zone: %v", err)
	}

	cfg := &config.Config{
		Server: config.ServerConfig{Bind: "127.0.0.1:0"},
		Zones: []config.ZoneConfig{
			{
				Name:  "bl.test",
				Type:  "ip4trie",
				Files: []string{zonePath},
			},
		},
	}

	_, addr := startTestServer(t, cfg)

	// Mixed/uppercase 0x20 query matches bl.test.
	msg, answers := sendDNSQuery(t, addr, "1.2.0.192.BL.TEST.", dns.QueryTypeA)
	if msg.Header.RCode != dns.RCodeNoError || len(answers) != 1 {
		t.Fatalf("expected 0x20 query to match bl.test, got rcode=%d answers=%d", msg.Header.RCode, len(answers))
	}
	if got := net.IP(answers[0].Data).String(); got != "127.0.0.2" {
		t.Fatalf("expected 127.0.0.2, got %s", got)
	}

	// Sibling domain notbl.test must NOT match bl.test.
	msg, answers = sendDNSQuery(t, addr, "1.2.0.192.notbl.test.", dns.QueryTypeA)
	if msg.Header.RCode != dns.RCodeNameErr || len(answers) != 0 {
		t.Fatalf("expected NXDOMAIN for sibling domain notbl.test, got rcode=%d answers=%d", msg.Header.RCode, len(answers))
	}
}

func TestCLIModeReload(t *testing.T) {
	tmpDir := t.TempDir()

	zonePath := filepath.Join(tmpDir, "rbl.txt")
	if err := os.WriteFile(zonePath, []byte("192.0.2.1 127.0.0.2\n"), 0o600); err != nil {
		t.Fatalf("failed to write initial zone: %v", err)
	}

	cfg := &config.Config{
		Server: config.ServerConfig{Bind: "127.0.0.1:0"},
		Zones: []config.ZoneConfig{
			{
				Name:  "bl.test",
				Type:  "ip4trie",
				Files: []string{zonePath},
			},
		},
	}

	srv, addr := startTestServer(t, cfg)

	// Confirm 192.0.2.2 is not yet listed.
	msg, _ := sendDNSQuery(t, addr, "2.2.0.192.bl.test.", dns.QueryTypeA)
	if msg.Header.RCode != dns.RCodeNameErr {
		t.Fatalf("expected NXDOMAIN before reload, got rcode=%d", msg.Header.RCode)
	}

	// Update zone file and call Reload() in CLI mode (ConfigPath == "").
	updated := "192.0.2.1 127.0.0.2\n192.0.2.2 127.0.0.3\n"
	if err := os.WriteFile(zonePath, []byte(updated), 0o600); err != nil {
		t.Fatalf("failed to update zone: %v", err)
	}
	if err := srv.Reload(); err != nil {
		t.Fatalf("Reload() failed: %v", err)
	}

	msg, answers := sendDNSQuery(t, addr, "2.2.0.192.bl.test.", dns.QueryTypeA)
	if msg.Header.RCode != dns.RCodeNoError || len(answers) != 1 {
		t.Fatalf("expected 127.0.0.3 after Reload(), got rcode=%d answers=%d", msg.Header.RCode, len(answers))
	}
	if got := net.IP(answers[0].Data).String(); got != "127.0.0.3" {
		t.Fatalf("expected 127.0.0.3, got %s", got)
	}

	// Update again and verify ReloadFile() works in CLI mode.
	updated2 := "192.0.2.3 127.0.0.4\n"
	if err := os.WriteFile(zonePath, []byte(updated2), 0o600); err != nil {
		t.Fatalf("failed to update zone second time: %v", err)
	}
	if err := srv.ReloadFile(zonePath); err != nil {
		t.Fatalf("ReloadFile() failed: %v", err)
	}

	msg, answers = sendDNSQuery(t, addr, "3.2.0.192.bl.test.", dns.QueryTypeA)
	if msg.Header.RCode != dns.RCodeNoError || len(answers) != 1 {
		t.Fatalf("expected 127.0.0.4 after ReloadFile(), got rcode=%d answers=%d", msg.Header.RCode, len(answers))
	}
	if got := net.IP(answers[0].Data).String(); got != "127.0.0.4" {
		t.Fatalf("expected 127.0.0.4, got %s", got)
	}
}

func TestConcurrentUDPQueries(t *testing.T) {
	tmpDir := t.TempDir()

	const numClients = 20
	var sb strings.Builder
	for i := 1; i <= numClients; i++ {
		sb.WriteString("192.0.2.")
		sb.WriteString(strconv.Itoa(i))
		sb.WriteString(" 127.0.0.")
		sb.WriteString(strconv.Itoa(i + 1))
		sb.WriteByte('\n')
	}

	zonePath := filepath.Join(tmpDir, "rbl.txt")
	if err := os.WriteFile(zonePath, []byte(sb.String()), 0o600); err != nil {
		t.Fatalf("failed to write zone: %v", err)
	}

	cfg := &config.Config{
		Server: config.ServerConfig{Bind: "127.0.0.1:0"},
		Zones: []config.ZoneConfig{
			{
				Name:  "bl.test",
				Type:  "ip4trie",
				Files: []string{zonePath},
			},
		},
	}

	_, addr := startTestServer(t, cfg)

	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 1; i <= numClients; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start

			txID := uint16(0x1000 + idx)
			qname := strconv.Itoa(idx) + ".2.0.192.bl.test."
			expectedIP := "127.0.0." + strconv.Itoa(idx+1)

			query := buildDNSQuery(t, txID, qname, dns.QueryTypeA, 0, true)
			msg, answers := sendRawDNSQuery(t, addr, query)

			if msg.Header.ID != txID {
				t.Errorf("client %d: expected txID 0x%x, got 0x%x", idx, txID, msg.Header.ID)
				return
			}
			if msg.Header.RCode != dns.RCodeNoError || len(answers) != 1 {
				t.Errorf("client %d: expected NOERROR with 1 answer, got rcode=%d answers=%d", idx, msg.Header.RCode, len(answers))
				return
			}
			if got := net.IP(answers[0].Data).String(); got != expectedIP {
				t.Errorf("client %d: expected %s, got %s", idx, expectedIP, got)
			}
		}(i)
	}

	close(start)
	wg.Wait()
}

func TestShutdownIdempotent(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Bind: "127.0.0.1:0"},
	}

	srv, _ := startTestServer(t, cfg)
	srv.Shutdown()
	srv.Shutdown()
}
