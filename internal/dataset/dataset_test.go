// Copyright (c) 2024 Elisamuel Resto Donate <sam@samresto.dev>
// SPDX-License-Identifier: MIT

package dataset

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func writeTempZone(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp zone %s: %v", name, err)
	}
	return path
}

func reverseIPv6(ipStr string) string {
	ip := net.ParseIP(ipStr).To16()
	nibbles := make([]string, 0, 32)
	for i := len(ip) - 1; i >= 0; i-- {
		nibbles = append(nibbles, strconv.FormatUint(uint64(ip[i]&0x0f), 16))
		nibbles = append(nibbles, strconv.FormatUint(uint64((ip[i]>>4)&0x0f), 16))
	}
	return strings.Join(nibbles, ".")
}

func TestIP6TrieDataset(t *testing.T) {
	zone := writeTempZone(t, "ip6.zone", `
$TTL 300
:2:IPv6 listed $ (max=$MAXRANGE6)
# IPv4 entries must be rejected
192.0.2.1
198.51.100.0/24
# Exact /128
2001:db8::1 :127.0.0.5:Exact host $
# /64 block with exclusion
2001:db8:abcd::/64
!2001:db8:abcd::5
# Non-nibble-aligned /47 block (covers 2001:db8:4000:: through 2001:db8:4001:ffff:...)
2001:db8:4000::/47 :127.0.0.9:Non-nibble $
`)

	ds, err := Load("ip6trie", []string{zone}, 600, true)
	if err != nil {
		t.Fatalf("Load ip6trie: %v", err)
	}

	// Only the 4 IPv6 entries should be counted (IPv4 entries rejected).
	if got := ds.Count(); got != 4 {
		t.Fatalf("Count() = %d, want 4", got)
	}

	// Exact /128 match
	res, err := ds.Query(reverseIPv6("2001:db8::1"), 1)
	if err != nil {
		t.Fatalf("Query /128 error: %v", err)
	}
	if res == nil {
		t.Fatal("expected match for 2001:db8::1, got nil")
	}
	if res.ARecord != "127.0.0.5" || res.TXTTemplate != "Exact host 2001:db8::1" || res.TTL != 600 {
		t.Errorf("got %+v, want A=127.0.0.5 TXT='Exact host 2001:db8::1' TTL=600", res)
	}

	// /64 match using :2: default shorthand and $ + $MAXRANGE6 substitution
	res, err = ds.Query(reverseIPv6("2001:db8:abcd::42"), 1)
	if err != nil {
		t.Fatalf("Query /64 error: %v", err)
	}
	if res == nil {
		t.Fatal("expected match for 2001:db8:abcd::42, got nil")
	}
	if res.ARecord != "127.0.0.2" {
		t.Errorf("ARecord = %q, want 127.0.0.2", res.ARecord)
	}
	wantTXT := "IPv6 listed 2001:db8:abcd::42 (max=47)"
	if res.TXTTemplate != wantTXT {
		t.Errorf("TXTTemplate = %q, want %q", res.TXTTemplate, wantTXT)
	}

	// Excluded host inside /64
	res, err = ds.Query(reverseIPv6("2001:db8:abcd::5"), 1)
	if err != nil {
		t.Fatalf("Query excluded error: %v", err)
	}
	if res != nil {
		t.Errorf("expected nil for excluded 2001:db8:abcd::5, got %+v", res)
	}

	// Non-nibble-aligned /47: in-range addresses
	for _, ip := range []string{"2001:db8:4000::1", "2001:db8:4001::ffff"} {
		res, err = ds.Query(reverseIPv6(ip), 1)
		if err != nil {
			t.Fatalf("Query %s error: %v", ip, err)
		}
		if res == nil || res.ARecord != "127.0.0.9" {
			t.Errorf("Query(%s) = %+v, want A=127.0.0.9", ip, res)
		}
	}

	// Non-nibble-aligned /47: out-of-range neighbor
	for _, ip := range []string{"2001:db8:4002::1", "2001:db8:3fff::1"} {
		res, err = ds.Query(reverseIPv6(ip), 1)
		if err != nil {
			t.Fatalf("Query %s error: %v", ip, err)
		}
		if res != nil {
			t.Errorf("Query(%s) = %+v, want nil", ip, res)
		}
	}
}

func TestIP4SetDataset(t *testing.T) {
	zone := writeTempZone(t, "ip4set.zone", `
:127.0.0.2:Default listed $
# Exclusion before broader CIDR
!192.0.2.10
192.0.2.0/24
# Broader CIDR before exclusion
198.51.100.0/24 :127.0.0.4:Block $ (max=$MAXRANGE4)
!198.51.100.20
# Same-prefix exclusion overrides listing
203.0.113.5 :127.0.0.7:Should be excluded
!203.0.113.5
# IPv6 must be ignored
2001:db8::/32
`)

	ds, err := Load("ip4set", []string{zone}, 300, true)
	if err != nil {
		t.Fatalf("Load ip4set: %v", err)
	}
	if got := ds.Count(); got != 6 {
		t.Fatalf("Count() = %d, want 6", got)
	}

	// Unlisted IP MUST return nil even when : default is set
	res, err := ds.Query("1.1.1.10", 1)
	if err != nil {
		t.Fatalf("Query unlisted error: %v", err)
	}
	if res != nil {
		t.Fatalf("expected nil for unlisted IP 10.1.1.1, got %+v", res)
	}

	// Listed IP using default value and $ substitution
	res, err = ds.Query("11.2.0.192", 1)
	if err != nil {
		t.Fatalf("Query listed error: %v", err)
	}
	if res == nil || res.ARecord != "127.0.0.2" || res.TXTTemplate != "Default listed 192.0.2.11" {
		t.Errorf("got %+v, want A=127.0.0.2 TXT='Default listed 192.0.2.11'", res)
	}

	// Exclusion declared BEFORE CIDR still overrides CIDR
	res, err = ds.Query("10.2.0.192", 1)
	if err != nil {
		t.Fatalf("Query excluded-before error: %v", err)
	}
	if res != nil {
		t.Errorf("expected nil for excluded 192.0.2.10, got %+v", res)
	}

	// Per-entry :A:TXT and $ + $MAXRANGE4 substitution
	res, err = ds.Query("21.100.51.198", 1)
	if err != nil {
		t.Fatalf("Query per-entry error: %v", err)
	}
	if res == nil || res.ARecord != "127.0.0.4" || res.TXTTemplate != "Block 198.51.100.21 (max=24)" {
		t.Errorf("got %+v, want A=127.0.0.4 TXT='Block 198.51.100.21 (max=24)'", res)
	}

	// Exclusion declared AFTER CIDR overrides CIDR
	res, err = ds.Query("20.100.51.198", 1)
	if err != nil {
		t.Fatalf("Query excluded-after error: %v", err)
	}
	if res != nil {
		t.Errorf("expected nil for excluded 198.51.100.20, got %+v", res)
	}

	// Same-prefix exclusion overrides listing
	res, err = ds.Query("5.113.0.203", 1)
	if err != nil {
		t.Fatalf("Query same-prefix excluded error: %v", err)
	}
	if res != nil {
		t.Errorf("expected nil for same-prefix excluded 203.0.113.5, got %+v", res)
	}
}

func TestIP4TrieDataset(t *testing.T) {
	zone := writeTempZone(t, "ip4trie.zone", `
:127.0.0.2:Listed $ ts=$TIMESTAMP max=$MAXRANGE4
10.0.0.0/16
!10.0.1.5
192.0.2.0/24 127.0.0.3
# IPv6 must be rejected before updating maxRange
2001:db8::/8
`)

	ds, err := Load("ip4trie", []string{zone}, 450, true)
	if err != nil {
		t.Fatalf("Load ip4trie: %v", err)
	}
	if got := ds.Count(); got != 3 {
		t.Fatalf("Count() = %d, want 3", got)
	}

	// CIDR match with $TIMESTAMP, $MAXRANGE4 (must be 16, not 8 from IPv6), and $
	res, err := ds.Query("42.1.0.10", 1)
	if err != nil {
		t.Fatalf("Query CIDR error: %v", err)
	}
	if res == nil {
		t.Fatal("expected match for 10.0.1.42, got nil")
	}
	if res.ARecord != "127.0.0.2" || res.TTL != 450 {
		t.Errorf("got A=%q TTL=%d, want A=127.0.0.2 TTL=450", res.ARecord, res.TTL)
	}
	if !strings.HasPrefix(res.TXTTemplate, "Listed 10.0.1.42 ts=") || !strings.HasSuffix(res.TXTTemplate, " max=16") {
		t.Errorf("TXTTemplate = %q, want prefix 'Listed 10.0.1.42 ts=' and suffix ' max=16'", res.TXTTemplate)
	}
	if strings.Contains(res.TXTTemplate, "$") {
		t.Errorf("unsubstituted variable in TXTTemplate: %q", res.TXTTemplate)
	}

	// Excluded IP inside CIDR
	res, err = ds.Query("5.1.0.10", 1)
	if err != nil {
		t.Fatalf("Query excluded error: %v", err)
	}
	if res != nil {
		t.Errorf("expected nil for excluded 10.0.1.5, got %+v", res)
	}

	// Bare IPv4 return value without leading colon
	res, err = ds.Query("99.2.0.192", 1)
	if err != nil {
		t.Fatalf("Query bare IPv4 error: %v", err)
	}
	if res == nil || res.ARecord != "127.0.0.3" || res.TXTTemplate != "" {
		t.Errorf("got %+v, want A=127.0.0.3 TXT=''", res)
	}

	// Node with IsEntry=true and empty Value must still be matched by findNode
	trieDS := ds.(*IP4TrieDataset)
	trieDS.insertTrie(net.ParseIP("203.0.113.7"), net.CIDRMask(32, 32), "", true, 450)
	if node := trieDS.findNode(net.ParseIP("203.0.113.7")); node == nil || !node.IsEntry || !node.Excluded {
		t.Errorf("findNode() for empty-value entry = %+v, want IsEntry=true Excluded=true", node)
	}
}

func TestIP4TSetAndIP6TSetDataset(t *testing.T) {
	ip4File := writeTempZone(t, "ip4tset.zone", `
$TTL 300
:127.0.0.2:TSet4 $
192.0.2.1
2001:db8::1
`)
	ds4, err := Load("ip4tset", []string{ip4File}, 300, true)
	if err != nil {
		t.Fatalf("Load ip4tset: %v", err)
	}
	if got := ds4.Count(); got != 1 {
		t.Fatalf("ip4tset Count() = %d, want 1", got)
	}
	res, err := ds4.Query("1.2.0.192", 1)
	if err != nil || res == nil || res.ARecord != "127.0.0.2" || res.TXTTemplate != "TSet4 192.0.2.1" {
		t.Errorf("ip4tset Query = (%+v, %v), want A=127.0.0.2 TXT='TSet4 192.0.2.1'", res, err)
	}
	if res, err = ds4.Query("2.2.0.192", 1); err != nil || res != nil {
		t.Errorf("ip4tset unlisted Query = (%+v, %v), want (nil, nil)", res, err)
	}

	ip6File := writeTempZone(t, "ip6tset.zone", `
$TTL 300
:127.0.0.6:TSet6 $
192.0.2.1
2001:db8::cafe
`)
	ds6, err := Load("ip6tset", []string{ip6File}, 300, true)
	if err != nil {
		t.Fatalf("Load ip6tset: %v", err)
	}
	if got := ds6.Count(); got != 1 {
		t.Fatalf("ip6tset Count() = %d, want 1 (IPv4 must be rejected)", got)
	}
	res, err = ds6.Query(reverseIPv6("2001:db8::cafe"), 1)
	if err != nil || res == nil || res.ARecord != "127.0.0.6" || res.TXTTemplate != "TSet6 2001:db8::cafe" {
		t.Errorf("ip6tset Query = (%+v, %v), want A=127.0.0.6 TXT='TSet6 2001:db8::cafe'", res, err)
	}
}

func TestDNSetDataset(t *testing.T) {
	zone := writeTempZone(t, "dnset.zone", `
$TTL 300
$SOA 300 ns1.example.com hostmaster.example.com 1 600 300 86400 300
:127.0.0.2:Blocked domain $
exact.example.com :127.0.0.3:Exact $
*.wild.example.com
!ok.wild.example.com
# Match before negation
flip1.example.com :127.0.0.4:Flip1
!flip1.example.com
# Negation before match
!flip2.example.com
flip2.example.com :127.0.0.5:Flip2
`)

	ds, err := Load("dnset", []string{zone}, 600, true)
	if err != nil {
		t.Fatalf("Load dnset: %v", err)
	}
	// Directives ($TTL, $SOA) must be skipped: 7 domain entries total.
	if got := ds.Count(); got != 7 {
		t.Fatalf("Count() = %d, want 7", got)
	}

	// Directive not indexed
	if res, qErr := ds.Query("$ttl", 1); qErr != nil || res != nil {
		t.Errorf("Query($ttl) = (%+v, %v), want (nil, nil)", res, qErr)
	}

	// Exact match
	res, err := ds.Query("exact.example.com", 1)
	if err != nil || res == nil || res.ARecord != "127.0.0.3" || res.TXTTemplate != "Exact exact.example.com" {
		t.Errorf("exact Query = (%+v, %v)", res, err)
	}

	// Wildcard match
	res, err = ds.Query("sub.wild.example.com", 1)
	if err != nil || res == nil || res.ARecord != "127.0.0.2" || res.TXTTemplate != "Blocked domain sub.wild.example.com" {
		t.Errorf("wildcard Query = (%+v, %v)", res, err)
	}

	// Exact negation overrides wildcard
	if res, err = ds.Query("ok.wild.example.com", 1); err != nil || res != nil {
		t.Errorf("wildcard negated Query = (%+v, %v), want (nil, nil)", res, err)
	}

	// Negation overrides exact match regardless of file order
	for _, d := range []string{"flip1.example.com", "flip2.example.com"} {
		if res, err = ds.Query(d, 1); err != nil || res != nil {
			t.Errorf("Query(%s) = (%+v, %v), want (nil, nil)", d, res, err)
		}
	}
}

func TestGenericDataset(t *testing.T) {
	zone := writeTempZone(t, "generic.zone", `
multi IN A 192.0.2.1
multi IN A 192.0.2.2
v6 IN AAAA 2001:db8::1
v6 IN AAAA 2001:db8::2
mail IN MX 10 mx1.example.com.
mail IN MX 20 mx2.example.com.
txt1 IN TXT "hello world"
quote IN TXT "
`)

	ds, err := Load("generic", []string{zone}, 777, true)
	if err != nil {
		t.Fatalf("Load generic: %v", err)
	}

	// Multiple A records + custom defaultTTL
	res, err := ds.Query("multi", 1)
	if err != nil || res == nil {
		t.Fatalf("Query multi A = (%+v, %v)", res, err)
	}
	if res.TTL != 777 {
		t.Errorf("TTL = %d, want 777", res.TTL)
	}
	if res.ARecord != "192.0.2.1" {
		t.Errorf("ARecord = %q, want 192.0.2.1", res.ARecord)
	}
	if len(res.ARecords) != 2 || res.ARecords[0] != "192.0.2.1" || res.ARecords[1] != "192.0.2.2" {
		t.Errorf("ARecords = %v, want [192.0.2.1 192.0.2.2]", res.ARecords)
	}

	// AAAA records
	res, err = ds.Query("v6", 28)
	if err != nil || res == nil {
		t.Fatalf("Query v6 AAAA = (%+v, %v)", res, err)
	}
	if len(res.AAAARecords) != 2 || res.AAAARecords[0] != "2001:db8::1" || res.AAAARecords[1] != "2001:db8::2" {
		t.Errorf("AAAARecords = %v, want [2001:db8::1 2001:db8::2]", res.AAAARecords)
	}

	// MX records
	res, err = ds.Query("mail", 15)
	if err != nil || res == nil {
		t.Fatalf("Query mail MX = (%+v, %v)", res, err)
	}
	if len(res.MXRecords) != 2 ||
		res.MXRecords[0] != (MXRecord{Preference: 10, Exchange: "mx1.example.com."}) ||
		res.MXRecords[1] != (MXRecord{Preference: 20, Exchange: "mx2.example.com."}) {
		t.Errorf("MXRecords = %+v", res.MXRecords)
	}

	// TXT record
	res, err = ds.Query("txt1", 16)
	if err != nil || res == nil || res.TXTTemplate != "hello world" || len(res.TXTRecords) != 1 {
		t.Errorf("Query txt1 TXT = (%+v, %v)", res, err)
	}

	// Single quote TXT must not panic
	res, err = ds.Query("quote", 16)
	if err != nil || res == nil || res.TXTTemplate != `"` {
		t.Errorf("Query quote TXT = (%+v, %v), want TXT='\"'", res, err)
	}
}

func TestCombinedDataset(t *testing.T) {
	ip4File := writeTempZone(t, "c_ip4.zone", "192.0.2.0/24 :127.0.0.2:IPv4 $\n")
	ip6File := writeTempZone(t, "c_ip6.zone", "2001:db8::/32 :127.0.0.3:IPv6 $\n")
	dnFile := writeTempZone(t, "c_dn.zone", "evil.example.com :127.0.0.4:Domain $\n")

	ds, err := Load("combined", []string{
		"ip4trie:" + ip4File,
		"ip6trie:" + ip6File,
		"dnset:" + dnFile,
	}, 300, true)
	if err != nil {
		t.Fatalf("Load combined: %v", err)
	}
	if got := ds.Count(); got != 3 {
		t.Fatalf("combined Count() = %d, want 3", got)
	}

	if res, qErr := ds.Query("5.2.0.192", 1); qErr != nil || res == nil || res.ARecord != "127.0.0.2" {
		t.Errorf("combined IPv4 Query = (%+v, %v)", res, qErr)
	}
	if res, qErr := ds.Query(reverseIPv6("2001:db8::9"), 1); qErr != nil || res == nil || res.ARecord != "127.0.0.3" {
		t.Errorf("combined IPv6 Query = (%+v, %v)", res, qErr)
	}
	if res, qErr := ds.Query("evil.example.com", 1); qErr != nil || res == nil || res.ARecord != "127.0.0.4" {
		t.Errorf("combined dnset Query = (%+v, %v)", res, qErr)
	}
}

func TestParseReverseIPStrict(t *testing.T) {
	if ip := parseReverseIP("4.3.2.1"); ip == nil || ip.String() != "1.2.3.4" {
		t.Errorf("parseReverseIP(4.3.2.1) = %v, want 1.2.3.4", ip)
	}
	if ip := parseReverseIP("4.3.2.1."); ip == nil || ip.String() != "1.2.3.4" {
		t.Errorf("parseReverseIP(4.3.2.1.) = %v, want 1.2.3.4", ip)
	}

	invalid4 := []string{
		"123abc.3.2.1",
		"+4.3.2.1",
		"-0.3.2.1",
		"256.3.2.1",
		"foo.4.3.2.1",
		"4.3.2.1.extra",
		"3.2.1",
		"",
	}
	for _, s := range invalid4 {
		if ip := parseReverseIP(s); ip != nil {
			t.Errorf("parseReverseIP(%q) = %v, want nil", s, ip)
		}
	}

	valid6 := reverseIPv6("2001:db8::1")
	if ip := parseReverseIPv6(valid6); ip == nil || !ip.Equal(net.ParseIP("2001:db8::1")) {
		t.Errorf("parseReverseIPv6(%q) = %v, want 2001:db8::1", valid6, ip)
	}

	// Replace first nibble with two-char hex "0f" -> must be rejected
	badNibble := "0f" + valid6[1:]
	if ip := parseReverseIPv6(badNibble); ip != nil {
		t.Errorf("parseReverseIPv6(%q) = %v, want nil", badNibble, ip)
	}
	// Replace first nibble with non-hex "g" -> must be rejected
	badChar := "g" + valid6[1:]
	if ip := parseReverseIPv6(badChar); ip != nil {
		t.Errorf("parseReverseIPv6(%q) = %v, want nil", badChar, ip)
	}
}
