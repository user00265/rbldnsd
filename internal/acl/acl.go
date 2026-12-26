// Copyright (c) 2024 Elisamuel Resto Donate <sam@samresto.dev>
// SPDX-License-Identifier: MIT

// Package acl implements access control lists for zone queries.
// It supports both file-based and inline ACL rules with allow/deny semantics.
package acl

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strings"
)

// ACL represents an access control list with allow and deny rules.
type ACL struct {
	Allow []net.IPNet
	Deny  []net.IPNet
}

func parseIPNet(s string) (net.IPNet, error) {
	if _, ipnet, err := net.ParseCIDR(s); err == nil {
		return *ipnet, nil
	}

	ip := net.ParseIP(s)
	if ip == nil {
		return net.IPNet{}, fmt.Errorf("invalid IP or CIDR %q", s)
	}

	if ip4 := ip.To4(); ip4 != nil {
		return net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)}, nil
	}

	return net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}, nil
}

// LoadACL loads an ACL from a file.
func LoadACL(filename string) (*ACL, error) {
	acl := &ACL{}

	if filename == "" {
		return acl, nil
	}

	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = file.Close()
	}()

	scanner := bufio.NewScanner(file)
	lineNum := 0
	mode := "allow" // default

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())

		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Directives
		if strings.HasPrefix(line, "allow:") {
			mode = "allow"
			continue
		}
		if strings.HasPrefix(line, "deny:") {
			mode = "deny"
			continue
		}

		ipnet, parseErr := parseIPNet(line)
		if parseErr != nil {
			return nil, fmt.Errorf("acl %s line %d: %w", filename, lineNum, parseErr)
		}

		if mode == "allow" {
			acl.Allow = append(acl.Allow, ipnet)
		} else {
			acl.Deny = append(acl.Deny, ipnet)
		}
	}

	if scanErr := scanner.Err(); scanErr != nil {
		return nil, scanErr
	}

	return acl, nil
}

// FromRules creates an ACL from inline rules (allow/deny string lists).
func FromRules(allow, deny []string) (*ACL, error) {
	acl := &ACL{}

	for i, rule := range allow {
		rule = strings.TrimSpace(rule)
		if rule == "" {
			continue
		}

		ipnet, err := parseIPNet(rule)
		if err != nil {
			return nil, fmt.Errorf("allow rule %d: %w", i, err)
		}
		acl.Allow = append(acl.Allow, ipnet)
	}

	for i, rule := range deny {
		rule = strings.TrimSpace(rule)
		if rule == "" {
			continue
		}

		ipnet, err := parseIPNet(rule)
		if err != nil {
			return nil, fmt.Errorf("deny rule %d: %w", i, err)
		}
		acl.Deny = append(acl.Deny, ipnet)
	}

	return acl, nil
}

// AllowQuery checks if the query from the given IP should be allowed.
func (a *ACL) AllowQuery(ip net.IP) bool {
	if len(a.Allow) == 0 && len(a.Deny) == 0 {
		return true
	}

	// Check deny list first
	for _, deny := range a.Deny {
		if deny.Contains(ip) {
			return false
		}
	}

	// If allow list exists, check it
	if len(a.Allow) > 0 {
		for _, allow := range a.Allow {
			if allow.Contains(ip) {
				return true
			}
		}
		return false
	}

	return true
}
