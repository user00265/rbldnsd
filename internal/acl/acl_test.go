// Copyright (c) 2024 Elisamuel Resto Donate <sam@samresto.dev>
// SPDX-License-Identifier: MIT

package acl

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAllowQueryEmptyACL(t *testing.T) {
	cases := []struct {
		name string
		acl  *ACL
	}{
		{name: "zero value struct", acl: &ACL{}},
	}

	fromEmpty, err := FromRules(nil, nil)
	if err != nil {
		t.Fatalf("FromRules(nil, nil) returned unexpected error: %v", err)
	}
	cases = append(cases, struct {
		name string
		acl  *ACL
	}{name: "FromRules empty", acl: fromEmpty})

	ips := []string{"192.0.2.1", "10.0.0.1", "2001:db8::1", "::1"}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, ipStr := range ips {
				if !tc.acl.AllowQuery(net.ParseIP(ipStr)) {
					t.Errorf("empty ACL denied %s, want allow", ipStr)
				}
			}
		})
	}
}

func TestAllowQueryAllowOnly(t *testing.T) {
	a, err := FromRules(
		[]string{
			"192.168.1.10",
			"10.0.0.0/8",
			"2001:db8::1",
			"2001:db8:1::/48",
		},
		nil,
	)
	if err != nil {
		t.Fatalf("FromRules failed: %v", err)
	}

	// Verify single IPv4 uses 4-byte IP and /32 mask, and single IPv6 uses 16-byte IP and /128 mask.
	if len(a.Allow[0].IP) != net.IPv4len {
		t.Errorf("single IPv4 IP length = %d, want %d", len(a.Allow[0].IP), net.IPv4len)
	}
	if ones, bits := a.Allow[0].Mask.Size(); ones != 32 || bits != 32 {
		t.Errorf("single IPv4 mask = /%d (bits %d), want /32 (bits 32)", ones, bits)
	}
	if len(a.Allow[2].IP) != net.IPv6len {
		t.Errorf("single IPv6 IP length = %d, want %d", len(a.Allow[2].IP), net.IPv6len)
	}
	if ones, bits := a.Allow[2].Mask.Size(); ones != 128 || bits != 128 {
		t.Errorf("single IPv6 mask = /%d (bits %d), want /128 (bits 128)", ones, bits)
	}

	tests := []struct {
		ip   string
		want bool
	}{
		{ip: "192.168.1.10", want: true},
		{ip: "192.168.1.11", want: false},
		{ip: "10.20.30.40", want: true},
		{ip: "11.0.0.1", want: false},
		{ip: "2001:db8::1", want: true},
		{ip: "2001:db8::2", want: false},
		{ip: "2001:db8:1::abcd", want: true},
		{ip: "2001:db8:2::1", want: false},
	}

	for _, tc := range tests {
		got := a.AllowQuery(net.ParseIP(tc.ip))
		if got != tc.want {
			t.Errorf("AllowQuery(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestAllowQueryDenyOnly(t *testing.T) {
	a, err := FromRules(
		nil,
		[]string{
			"203.0.113.0/24",
			"198.51.100.42",
			"2001:db8:bad::/48",
		},
	)
	if err != nil {
		t.Fatalf("FromRules failed: %v", err)
	}

	tests := []struct {
		ip   string
		want bool
	}{
		{ip: "203.0.113.5", want: false},
		{ip: "203.0.114.5", want: true},
		{ip: "198.51.100.42", want: false},
		{ip: "198.51.100.43", want: true},
		{ip: "2001:db8:bad::1", want: false},
		{ip: "2001:db8:good::1", want: true},
	}

	for _, tc := range tests {
		got := a.AllowQuery(net.ParseIP(tc.ip))
		if got != tc.want {
			t.Errorf("AllowQuery(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestAllowQueryDenyOverridesAllow(t *testing.T) {
	a, err := FromRules(
		[]string{"192.168.0.0/16", "2001:db8::/32"},
		[]string{"192.168.1.0/24", "192.168.2.50", "2001:db8:dead::/48"},
	)
	if err != nil {
		t.Fatalf("FromRules failed: %v", err)
	}

	tests := []struct {
		ip   string
		want bool
	}{
		{ip: "192.168.2.1", want: true},
		{ip: "192.168.1.5", want: false},      // denied subnet inside allowed supernet
		{ip: "192.168.2.50", want: false},     // denied single IP inside allowed supernet
		{ip: "10.0.0.1", want: false},         // not in allow list
		{ip: "2001:db8:1::1", want: true},     // allowed IPv6
		{ip: "2001:db8:dead::1", want: false}, // denied IPv6 subnet inside allowed supernet
		{ip: "2001:db9::1", want: false},      // not in allow list
	}

	for _, tc := range tests {
		got := a.AllowQuery(net.ParseIP(tc.ip))
		if got != tc.want {
			t.Errorf("AllowQuery(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestFromRulesInvalidEntriesReturnError(t *testing.T) {
	tests := []struct {
		name    string
		allow   []string
		deny    []string
		wantSub []string
	}{
		{
			name:    "invalid CIDR in allow",
			allow:   []string{"10.0.0.0/8", "192.168.0.0/33"},
			wantSub: []string{"allow", "1", "192.168.0.0/33"},
		},
		{
			name:    "invalid IP in allow",
			allow:   []string{"not an ip"},
			wantSub: []string{"allow", "0", "not an ip"},
		},
		{
			name:    "invalid CIDR in deny",
			deny:    []string{"2001:db8::/129"},
			wantSub: []string{"deny", "0", "2001:db8::/129"},
		},
		{
			name:    "invalid IP in deny",
			allow:   []string{"10.0.0.0/8"},
			deny:    []string{"192.0.2.1", "not an ip"},
			wantSub: []string{"deny", "1", "not an ip"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := FromRules(tc.allow, tc.deny)
			if err == nil {
				t.Fatalf("FromRules(%v, %v) succeeded with %+v, want error", tc.allow, tc.deny, got)
			}
			for _, sub := range tc.wantSub {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("error %q does not contain %q", err.Error(), sub)
				}
			}
		})
	}
}

func TestLoadACLValidFile(t *testing.T) {
	content := strings.Join([]string{
		"# Default mode is allow",
		"10.0.0.0/8",
		"",
		"  # Indented comment",
		"allow:",
		"192.168.0.0/16",
		"2001:db8::1",
		"",
		"deny:",
		"192.168.1.0/24",
		"10.0.0.99",
	}, "\n")

	path := filepath.Join(t.TempDir(), "acl.txt")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("failed to write test ACL file: %v", err)
	}

	a, err := LoadACL(path)
	if err != nil {
		t.Fatalf("LoadACL failed: %v", err)
	}

	tests := []struct {
		ip   string
		want bool
	}{
		{ip: "10.1.2.3", want: true},
		{ip: "10.0.0.99", want: false},
		{ip: "192.168.2.1", want: true},
		{ip: "192.168.1.5", want: false},
		{ip: "2001:db8::1", want: true},
		{ip: "203.0.113.1", want: false},
	}

	for _, tc := range tests {
		got := a.AllowQuery(net.ParseIP(tc.ip))
		if got != tc.want {
			t.Errorf("AllowQuery(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestLoadACLInvalidLineReturnsError(t *testing.T) {
	content := strings.Join([]string{
		"# Header comment",
		"allow:",
		"192.168.0.0/16",
		"deny:",
		"192.168.0.0/33",
	}, "\n")

	path := filepath.Join(t.TempDir(), "bad_acl.txt")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("failed to write test ACL file: %v", err)
	}

	a, err := LoadACL(path)
	if err == nil {
		t.Fatalf("LoadACL succeeded with %+v, want error", a)
	}
	for _, sub := range []string{"line 5", "192.168.0.0/33"} {
		if !strings.Contains(err.Error(), sub) {
			t.Errorf("error %q does not contain %q", err.Error(), sub)
		}
	}
}

func TestLoadACLEmptyAndMissingFile(t *testing.T) {
	a, err := LoadACL("")
	if err != nil {
		t.Fatalf("LoadACL(\"\") failed: %v", err)
	}
	if !a.AllowQuery(net.ParseIP("192.0.2.1")) {
		t.Error("LoadACL(\"\") denied query, want allow")
	}

	missing := filepath.Join(t.TempDir(), "does-not-exist.txt")
	if _, loadErr := LoadACL(missing); loadErr == nil {
		t.Fatal("LoadACL on nonexistent file succeeded, want error")
	}
}
