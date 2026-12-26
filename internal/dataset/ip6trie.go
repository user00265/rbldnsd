// Copyright (c) 2024 Elisamuel Resto Donate <sam@samresto.dev>
// SPDX-License-Identifier: MIT

package dataset

import (
	"bufio"
	"log/slog"
	"net"
	"os"
	"strings"
)

// IP6TrieNode is a node in the 128-bit binary IPv6 trie
type IP6TrieNode struct {
	Value    string
	TTL      uint32
	Children [2]*IP6TrieNode
	Excluded bool
	IsEntry  bool
}

// IP6TrieDataset uses a 128-bit binary trie for IPv6 matching
type IP6TrieDataset struct {
	root      *IP6TrieNode
	defVal    string
	defTTL    uint32
	maxRange  int   // Maximum CIDR prefix length (for $MAXRANGE6)
	timestamp int64 // Zone file modification time (for $TIMESTAMP)
}

func (ds *IP6TrieDataset) Count() int {
	return ds.countNodes(ds.root)
}

func (ds *IP6TrieDataset) countNodes(node *IP6TrieNode) int {
	if node == nil {
		return 0
	}
	count := 0
	if node.IsEntry {
		count = 1
	}
	return count + ds.countNodes(node.Children[0]) + ds.countNodes(node.Children[1])
}

// Query looks up an IPv6 address in the trie
func (ds *IP6TrieDataset) Query(name string, qtype uint16) (*QueryResult, error) {
	ip := parseReverseIPv6(name)
	if ip == nil {
		return nil, nil
	}

	node := ds.findNode(ip)
	if node == nil || !node.IsEntry || node.Excluded {
		return nil, nil
	}

	value := node.Value
	if value == "" {
		value = ds.defVal
	}
	if value == "" {
		value = "127.0.0.2|"
	}

	// Split A|TXT format
	parts := strings.SplitN(value, "|", 2)
	aRecord := parts[0]
	txtTemplate := ""
	if len(parts) > 1 {
		txtTemplate = parts[1]
	}
	// Substitute variables in TXT template
	txtTemplate = substituteTXTWithMetadata(txtTemplate, ip.String(), ds.timestamp, ds.maxRange, true)

	ttl := node.TTL
	if ttl == 0 {
		ttl = ds.defTTL
	}

	return &QueryResult{TTL: ttl, ARecord: aRecord, TXTTemplate: txtTemplate}, nil
}

// findNode traverses the 128-bit binary trie for an IPv6 address
func (ds *IP6TrieDataset) findNode(ip net.IP) *IP6TrieNode {
	if ip.To4() != nil {
		return nil
	}
	ip6 := ip.To16()
	if ip6 == nil {
		return nil
	}

	node := ds.root
	var best *IP6TrieNode

	for _, octet := range ip6 {
		for bit := 7; bit >= 0; bit-- {
			if node == nil {
				break
			}
			if node.IsEntry {
				best = node
			}
			idx := (octet >> uint(bit)) & 1
			node = node.Children[idx]
		}
		if node == nil {
			break
		}
	}

	if node != nil && node.IsEntry {
		best = node
	}

	return best
}

// parseIP6TrieFile parses an ip6trie zone file
func parseIP6TrieFile(filename string, ds *IP6TrieDataset, silent bool) error {
	file, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()

	// Get file modification time for $TIMESTAMP
	if fileInfo, statErr := os.Stat(filename); statErr == nil {
		ds.timestamp = fileInfo.ModTime().Unix()
	}

	scanner := bufio.NewScanner(file)
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())

		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Skip directives
		if strings.HasPrefix(line, "$") {
			continue
		}

		// Handle exclusion
		excluded := false
		if strings.HasPrefix(line, "!") {
			excluded = true
			line = line[1:]
		}

		// Handle default value (:A:TXT format)
		if strings.HasPrefix(line, ":") {
			aRecord, txtTemplate := parseATxt(line)
			if aRecord != "" {
				ds.defVal = aRecord + "|" + txtTemplate
			}
			continue
		}

		fields := strings.Fields(line)
		if len(fields) < 1 {
			continue
		}

		ipStr := fields[0]
		value := ds.defVal
		if len(fields) > 1 {
			// Parse A:TXT format for this entry
			aRecord, txtTemplate := parseATxt(strings.Join(fields[1:], " "))
			value = aRecord + "|" + txtTemplate
		}

		// If no value set, use 127.0.0.2
		if value == "" {
			value = "127.0.0.2|"
		}

		// Parse IPv6/CIDR and reject IPv4 addresses
		_, ipnet, cidrErr := net.ParseCIDR(ipStr)
		if cidrErr != nil {
			ip := net.ParseIP(ipStr)
			if ip == nil {
				if !silent {
					slog.Warn("invalid IPv6 address", "line", lineNum, "value", ipStr)
				}
				continue
			}
			if ip.To4() != nil {
				continue
			}
			ipnet = &net.IPNet{IP: ip.To16(), Mask: net.CIDRMask(128, 128)}
		} else if ipnet.IP.To4() != nil {
			continue
		}

		// Track maximum CIDR prefix length for $MAXRANGE6
		ones, _ := ipnet.Mask.Size()
		if ones < ds.maxRange || ds.maxRange == 0 {
			ds.maxRange = ones
		}

		// Insert into trie
		ds.insertTrie(ipnet.IP, ipnet.Mask, value, excluded, ds.defTTL)
		slog.Debug("ip6trie entry added", "ip", ipnet.String(), "value", value, "excluded", excluded)
	}

	return scanner.Err()
}

// insertTrie inserts an IPv6 CIDR block into the 128-bit binary trie
func (ds *IP6TrieDataset) insertTrie(ip net.IP, mask net.IPMask, value string, excluded bool, ttl uint32) {
	if ip.To4() != nil {
		return
	}
	ip6 := ip.To16()
	if ip6 == nil {
		return
	}

	node := ds.root
	ones, _ := mask.Size()

	for i := 0; i < ones; i++ {
		octetIdx := i / 8
		bitIdx := 7 - (i % 8)
		bit := (ip6[octetIdx] >> uint(bitIdx)) & 1

		if node.Children[bit] == nil {
			node.Children[bit] = &IP6TrieNode{}
		}
		node = node.Children[bit]
	}

	node.Value = value
	node.TTL = ttl
	node.Excluded = excluded
	node.IsEntry = true
}
