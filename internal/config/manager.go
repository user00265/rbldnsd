// Copyright (c) 2024 Elisamuel Resto Donate <sam@samresto.dev>
// SPDX-License-Identifier: MIT

// Package config implements dynamic config file monitoring and reloading.
package config

import (
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
)

const defaultReloadDebounceSeconds = 2

// Manager watches a config file for changes and reloads zones.
type Manager struct {
	Path     string
	OnReload func(*Config, ZoneChanges) error

	cfg      *Config
	mu       sync.RWMutex
	watcher  *fsnotify.Watcher
	done     chan struct{}
	timerMu  sync.Mutex
	timer    *time.Timer
	stopOnce sync.Once
	wg       sync.WaitGroup
}

// ZoneChanges describes what zones were added, removed, or updated.
type ZoneChanges struct {
	Added         []string // Zone names that were added
	Removed       []string // Zone names that were removed
	Updated       []string // Zone names that had config changes
	ServerChanged bool     // Server config (bind, timeout) changed
}

// Start loads the initial config if needed and begins watching the config file's directory for changes.
func (m *Manager) Start() error {
	m.mu.Lock()
	if m.cfg == nil {
		cfg, err := LoadConfig(m.Path)
		if err != nil {
			m.mu.Unlock()
			return err
		}
		m.cfg = cfg
	}
	m.mu.Unlock()

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("failed to create watcher: %w", err)
	}

	dir := filepath.Dir(filepath.Clean(m.Path))
	if addErr := watcher.Add(dir); addErr != nil {
		_ = watcher.Close()
		return fmt.Errorf("failed to watch config directory: %w", addErr)
	}

	m.watcher = watcher
	m.done = make(chan struct{})

	slog.Info("watching config file", "path", m.Path)

	m.wg.Add(1)
	go m.watchLoop()
	return nil
}

// Stop stops watching the config file and waits for the watch loop to exit.
func (m *Manager) Stop() {
	m.stopOnce.Do(func() {
		m.timerMu.Lock()
		if m.done != nil {
			close(m.done)
		}
		if m.timer != nil {
			m.timer.Stop()
			m.timer = nil
		}
		m.timerMu.Unlock()

		if m.watcher != nil {
			if err := m.watcher.Close(); err != nil {
				slog.Error("failed to close config watcher", "error", err)
			}
		}
	})
	m.wg.Wait()
}

// Current returns the currently loaded config in a thread-safe manner.
func (m *Manager) Current() *Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg
}

// watchLoop monitors config file changes with debouncing.
func (m *Manager) watchLoop() {
	defer m.wg.Done()

	cleanPath := filepath.Clean(m.Path)

	for {
		select {
		case event, ok := <-m.watcher.Events:
			if !ok {
				return
			}

			if filepath.Clean(event.Name) != cleanPath {
				continue
			}

			if event.Has(fsnotify.Write) || event.Has(fsnotify.Create) {
				slog.Info("config file changed", "path", event.Name)

				debounce := defaultReloadDebounceSeconds
				if cfg := m.Current(); cfg != nil && cfg.Server.ReloadDebounce > 0 {
					debounce = cfg.Server.ReloadDebounce
				}

				m.timerMu.Lock()
				select {
				case <-m.done:
					m.timerMu.Unlock()
					return
				default:
				}
				if m.timer != nil {
					m.timer.Stop()
				}
				m.timer = time.AfterFunc(time.Duration(debounce)*time.Second, func() {
					select {
					case <-m.done:
						return
					default:
					}
					m.reloadConfig()
				})
				m.timerMu.Unlock()
			}

		case err, ok := <-m.watcher.Errors:
			if !ok {
				return
			}
			slog.Error("config watcher error", "error", err)

		case <-m.done:
			return
		}
	}
}

// reloadConfig reloads the config file and applies changes.
func (m *Manager) reloadConfig() {
	newCfg, err := LoadConfig(m.Path)
	if err != nil {
		slog.Error("failed to reload config", "error", err)
		return
	}

	m.mu.Lock()
	oldCfg := m.cfg
	m.cfg = newCfg
	m.mu.Unlock()

	changes := m.detectChanges(oldCfg, newCfg)

	if m.OnReload != nil {
		startTime := time.Now()
		if reloadErr := m.OnReload(newCfg, changes); reloadErr != nil {
			slog.Error("failed to apply config changes", "error", reloadErr)
			m.mu.Lock()
			m.cfg = oldCfg
			m.mu.Unlock()
			return
		}
		duration := time.Since(startTime)
		slog.Info("config reloaded successfully", "duration", duration)
	}
}

// detectChanges compares old and new configs to determine what changed.
func (m *Manager) detectChanges(oldCfg, newCfg *Config) ZoneChanges {
	changes := ZoneChanges{}

	if oldCfg.Server.Bind != newCfg.Server.Bind || oldCfg.Server.Timeout != newCfg.Server.Timeout {
		changes.ServerChanged = true
		slog.Info("server config changed", "bind", newCfg.Server.Bind, "timeout", newCfg.Server.Timeout)
	}

	oldZones := make(map[string]ZoneConfig, len(oldCfg.Zones))
	for _, z := range oldCfg.Zones {
		oldZones[z.Name] = z
	}

	newZones := make(map[string]ZoneConfig, len(newCfg.Zones))
	for _, z := range newCfg.Zones {
		newZones[z.Name] = z
	}

	for name := range newZones {
		if _, exists := oldZones[name]; !exists {
			changes.Added = append(changes.Added, name)
			slog.Info("zone added", "zone", name)
		}
	}

	for name := range oldZones {
		if _, exists := newZones[name]; !exists {
			changes.Removed = append(changes.Removed, name)
			slog.Info("zone removed", "zone", name)
		}
	}

	for name, newZone := range newZones {
		if oldZone, exists := oldZones[name]; exists {
			if zoneConfigChanged(oldZone, newZone) {
				changes.Updated = append(changes.Updated, name)
				slog.Info("zone updated", "zone", name)
			}
		}
	}

	return changes
}

// zoneConfigChanged checks if a zone's configuration changed.
func zoneConfigChanged(old, updated ZoneConfig) bool {
	return old.Type != updated.Type ||
		old.ACL != updated.ACL ||
		old.SOA != updated.SOA ||
		!slices.Equal(old.Files, updated.Files) ||
		!slices.Equal(old.NS, updated.NS) ||
		!slices.Equal(old.ACLRule.Allow, updated.ACLRule.Allow) ||
		!slices.Equal(old.ACLRule.Deny, updated.ACLRule.Deny)
}
