// Copyright (c) 2024 Elisamuel Resto Donate <sam@samresto.dev>
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveConfigPrecedence(t *testing.T) {
	dir := t.TempDir()

	cliCfgPath := filepath.Join(dir, "cli.yaml")
	if err := os.WriteFile(cliCfgPath, []byte(`
server:
  bind: "127.0.0.1:5301"
logging:
  level: "warn"
zones:
  - name: cli.example.com
    type: ip4trie
    files:
      - /tmp/cli.txt
`), 0o600); err != nil {
		t.Fatalf("write cli config: %v", err)
	}

	envCfgPath := filepath.Join(dir, "env.yaml")
	if err := os.WriteFile(envCfgPath, []byte(`
server:
  bind: "127.0.0.1:5302"
logging:
  level: "error"
zones:
  - name: env.example.com
    type: dnset
    files:
      - /tmp/env.txt
`), 0o600); err != nil {
		t.Fatalf("write env config: %v", err)
	}

	t.Run("flag -c overrides CONFIG_PATH and -z", func(t *testing.T) {
		t.Setenv("CONFIG_PATH", envCfgPath)
		t.Setenv("LOG_LEVEL", "")

		cfg, cfgPath, err := resolveConfig(cliCfgPath, "127.0.0.1:9999", "z.example.com:ip4trie:/tmp/z.txt")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfgPath != cliCfgPath {
			t.Errorf("cfgPath = %q, want %q", cfgPath, cliCfgPath)
		}
		if cfg.Server.Bind != "127.0.0.1:5301" {
			t.Errorf("bind = %q, want 127.0.0.1:5301", cfg.Server.Bind)
		}
		if cfg.Logging.Level != "warn" {
			t.Errorf("log level = %q, want warn", cfg.Logging.Level)
		}
	})

	t.Run("CONFIG_PATH used when -c and -z are empty", func(t *testing.T) {
		t.Setenv("CONFIG_PATH", envCfgPath)
		t.Setenv("LOG_LEVEL", "")

		cfg, cfgPath, err := resolveConfig("", "", "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfgPath != envCfgPath {
			t.Errorf("cfgPath = %q, want %q", cfgPath, envCfgPath)
		}
		if cfg.Server.Bind != "127.0.0.1:5302" {
			t.Errorf("bind = %q, want 127.0.0.1:5302", cfg.Server.Bind)
		}
		if cfg.Logging.Level != "error" {
			t.Errorf("log level = %q, want error", cfg.Logging.Level)
		}
	})

	t.Run("-z overrides CONFIG_PATH when -c is empty", func(t *testing.T) {
		t.Setenv("CONFIG_PATH", envCfgPath)
		t.Setenv("LOG_LEVEL", "")

		cfg, cfgPath, err := resolveConfig("", "127.0.0.1:5353", "bl.example.com:ip4trie:/tmp/a.txt,/tmp/b.txt")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfgPath != "" {
			t.Errorf("cfgPath = %q, want empty", cfgPath)
		}
		if cfg.Server.Bind != "127.0.0.1:5353" {
			t.Errorf("bind = %q, want 127.0.0.1:5353", cfg.Server.Bind)
		}
		if len(cfg.Zones) != 1 {
			t.Fatalf("len(zones) = %d, want 1", len(cfg.Zones))
		}
		if cfg.Zones[0].Name != "bl.example.com" || cfg.Zones[0].Type != "ip4trie" {
			t.Errorf("zone = %+v, unexpected name/type", cfg.Zones[0])
		}
		if len(cfg.Zones[0].Files) != 2 || cfg.Zones[0].Files[0] != "/tmp/a.txt" || cfg.Zones[0].Files[1] != "/tmp/b.txt" {
			t.Errorf("zone files = %v, want [/tmp/a.txt /tmp/b.txt]", cfg.Zones[0].Files)
		}
	})

	t.Run("no config and no zones returns errNoConfig", func(t *testing.T) {
		t.Setenv("CONFIG_PATH", "")
		t.Setenv("LOG_LEVEL", "")

		_, _, err := resolveConfig("", "", "")
		if !errors.Is(err, errNoConfig) {
			t.Errorf("err = %v, want errNoConfig", err)
		}
	})
}

func TestResolveConfigLogLevelPrecedence(t *testing.T) {
	dir := t.TempDir()

	cfgWithLevel := filepath.Join(dir, "with_level.yaml")
	if err := os.WriteFile(cfgWithLevel, []byte("logging:\n  level: warn\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfgEmptyLevel := filepath.Join(dir, "empty_level.yaml")
	if err := os.WriteFile(cfgEmptyLevel, []byte("logging:\n  level: \"\"\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Run("LOG_LEVEL overrides file config", func(t *testing.T) {
		t.Setenv("CONFIG_PATH", "")
		t.Setenv("LOG_LEVEL", "debug")

		cfg, _, err := resolveConfig(cfgWithLevel, "", "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.Logging.Level != "debug" {
			t.Errorf("level = %q, want debug", cfg.Logging.Level)
		}
	})

	t.Run("LOG_LEVEL overrides CLI default", func(t *testing.T) {
		t.Setenv("CONFIG_PATH", "")
		t.Setenv("LOG_LEVEL", "error")

		cfg, _, err := resolveConfig("", "", "bl.example.com:ip4trie:/tmp/a.txt")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.Logging.Level != "error" {
			t.Errorf("level = %q, want error", cfg.Logging.Level)
		}
	})

	t.Run("empty file level and empty LOG_LEVEL defaults to info", func(t *testing.T) {
		t.Setenv("CONFIG_PATH", "")
		t.Setenv("LOG_LEVEL", "")

		cfg, _, err := resolveConfig(cfgEmptyLevel, "", "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.Logging.Level != "info" {
			t.Errorf("level = %q, want info", cfg.Logging.Level)
		}
	})
}

func TestParseZoneSpecs(t *testing.T) {
	t.Run("multiple specs with extra whitespace", func(t *testing.T) {
		zones, err := parseZoneSpecs("  bl.example.com:ip4trie:/a.txt,/b.txt \t dns.example.com:dnset:/c.txt  ")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(zones) != 2 {
			t.Fatalf("len(zones) = %d, want 2", len(zones))
		}
		if zones[0].Name != "bl.example.com" || zones[0].Type != "ip4trie" || len(zones[0].Files) != 2 {
			t.Errorf("zones[0] = %+v", zones[0])
		}
		if zones[1].Name != "dns.example.com" || zones[1].Type != "dnset" || len(zones[1].Files) != 1 {
			t.Errorf("zones[1] = %+v", zones[1])
		}
	})

	invalid := []struct {
		name string
		spec string
	}{
		{name: "whitespace only", spec: "   "},
		{name: "missing type and files", spec: "bl.example.com"},
		{name: "missing files", spec: "bl.example.com:ip4trie"},
		{name: "empty name", spec: ":ip4trie:/a.txt"},
		{name: "empty type", spec: "bl.example.com::/a.txt"},
		{name: "empty files", spec: "bl.example.com:ip4trie:"},
		{name: "trailing comma in files", spec: "bl.example.com:ip4trie:/a.txt,"},
		{name: "leading comma in files", spec: "bl.example.com:ip4trie:,/a.txt"},
		{name: "second spec malformed", spec: "bl.example.com:ip4trie:/a.txt badspec"},
	}

	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseZoneSpecs(tc.spec); err == nil {
				t.Errorf("parseZoneSpecs(%q) expected error, got nil", tc.spec)
			}
		})
	}
}

func TestMultiLevelHandlerRouting(t *testing.T) {
	var stdoutBuf, stderrBuf bytes.Buffer
	h := &multiLevelHandler{
		infoHandler:  slog.NewTextHandler(&stdoutBuf, &slog.HandlerOptions{Level: slog.LevelDebug}),
		errorHandler: slog.NewTextHandler(&stderrBuf, &slog.HandlerOptions{Level: slog.LevelError}),
	}
	logger := slog.New(h)

	logger.Debug("debug message")
	logger.Info("info message")
	logger.Warn("warn message")
	logger.Error("error message")

	stdout := stdoutBuf.String()
	stderr := stderrBuf.String()

	for _, msg := range []string{"debug message", "info message", "warn message"} {
		if !strings.Contains(stdout, msg) {
			t.Errorf("stdout missing %q: %s", msg, stdout)
		}
		if strings.Contains(stderr, msg) {
			t.Errorf("stderr unexpectedly contains %q: %s", msg, stderr)
		}
	}

	if !strings.Contains(stderr, "error message") {
		t.Errorf("stderr missing error message: %s", stderr)
	}
	if strings.Contains(stdout, "error message") {
		t.Errorf("stdout unexpectedly contains error message: %s", stdout)
	}
}
