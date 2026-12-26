// Copyright (c) 2024 Elisamuel Resto Donate <sam@samresto.dev>
// SPDX-License-Identifier: MIT

// Package server implements the DNS server for rbldnsd.
// It handles UDP queries, zone routing, ACL enforcement, and metrics collection.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/user00265/rbldnsd/internal/acl"
	"github.com/user00265/rbldnsd/internal/config"
	"github.com/user00265/rbldnsd/internal/dataset"
	"github.com/user00265/rbldnsd/internal/dns"
	"github.com/user00265/rbldnsd/internal/metrics"
)

// Server represents the DNS server instance.
// It manages multiple zones and handles incoming UDP queries.
type Server struct {
	Config     *config.Config
	ConfigPath string
	Ready      chan struct{} // optional; closed once UDP listener is bound

	cfg             *config.Config
	cfgMu           sync.RWMutex
	configMgr       *config.Manager
	zones           map[string]*Zone
	zonesMu         sync.RWMutex
	listener        *net.UDPConn
	listenerMu      sync.RWMutex
	done            atomic.Bool
	shutdownOnce    sync.Once
	wg              sync.WaitGroup
	watchWg         sync.WaitGroup
	metrics         *metrics.Metrics
	watcher         *fsnotify.Watcher
	watchedFiles    map[string]struct{}
	pendingFiles    map[string]struct{}
	autoReload      bool
	reloadDebounce  time.Duration
	reloadTimer     *time.Timer
	reloadMu        sync.Mutex
	readTimeout     time.Duration
	shutdownTimeout time.Duration
	udpBufferSize   int
	defaultTTL      uint32
	soaRefresh      uint32
	soaRetry        uint32
	soaExpire       uint32
	soaMinimum      uint32
}

// Zone represents a DNS zone with its dataset and configuration.
type Zone struct {
	name     string
	dataType string
	files    []string
	dataset  dataset.Dataset
	acl      *acl.ACL
	ns       []string
	soa      *config.SOAConfig
}

// Init applies defaults, initializes metrics, loads zones, and starts optional watchers.
func (s *Server) Init(ctx context.Context) error {
	cfg := s.Config
	if cfg == nil {
		cfg = &config.Config{}
	}

	cfgCopy := *cfg
	if cfgCopy.Server.Bind == "" {
		cfgCopy.Server.Bind = "0.0.0.0:53"
	}

	s.cfgMu.Lock()
	s.cfg = &cfgCopy
	s.cfgMu.Unlock()

	s.zones = make(map[string]*Zone)
	s.autoReload = cfgCopy.Server.AutoReload
	s.reloadDebounce = time.Duration(cfgCopy.Server.ReloadDebounce) * time.Second
	s.readTimeout = time.Duration(cfgCopy.Server.ReadTimeout) * time.Second
	s.shutdownTimeout = time.Duration(cfgCopy.Server.ShutdownTimeout) * time.Second
	s.udpBufferSize = cfgCopy.Server.UDPBufferSize
	s.defaultTTL = cfgCopy.Server.DefaultTTL
	s.soaRefresh = cfgCopy.Server.SOARefresh
	s.soaRetry = cfgCopy.Server.SOARetry
	s.soaExpire = cfgCopy.Server.SOAExpire
	s.soaMinimum = cfgCopy.Server.SOAMinimum

	if s.reloadDebounce == 0 {
		s.reloadDebounce = 2 * time.Second
	}
	if s.readTimeout == 0 {
		s.readTimeout = 1 * time.Second
	}
	if s.shutdownTimeout == 0 {
		s.shutdownTimeout = 5 * time.Second
	}
	if s.udpBufferSize == 0 {
		s.udpBufferSize = 512
	}
	if s.defaultTTL == 0 {
		s.defaultTTL = 3600
	}
	if s.soaRefresh == 0 {
		s.soaRefresh = 3600
	}
	if s.soaRetry == 0 {
		s.soaRetry = 600
	}
	if s.soaExpire == 0 {
		s.soaExpire = 86400
	}
	if s.soaMinimum == 0 {
		s.soaMinimum = 3600
	}

	m := &metrics.Metrics{
		OTELEndpoint:       cfgCopy.Metrics.OTELEndpoint,
		PrometheusEndpoint: cfgCopy.Metrics.PrometheusEndpoint,
	}
	if err := m.Start(ctx); err != nil {
		slog.Warn("failed to initialize metrics", "error", err)
	} else {
		s.metrics = m
	}

	if err := s.loadZones(&cfgCopy); err != nil {
		if s.metrics != nil {
			_ = s.metrics.Shutdown(ctx)
		}
		return err
	}

	if s.ConfigPath != "" {
		mgr := &config.Manager{
			Path:     s.ConfigPath,
			OnReload: s.handleConfigReload,
		}
		if err := mgr.Start(); err != nil {
			slog.Warn("failed to start config manager", "error", err)
		} else {
			s.configMgr = mgr
		}
	}

	if s.autoReload {
		if err := s.initFileWatcher(&cfgCopy); err != nil {
			slog.Warn("failed to initialize file watcher", "error", err)
			slog.Info("automatic reload disabled, use SIGHUP for manual reload")
			s.autoReload = false
		} else {
			slog.Info("automatic zone file monitoring enabled", "debounce", s.reloadDebounce)
		}
	}

	return nil
}

func (s *Server) currentConfig() *config.Config {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.cfg
}

func (s *Server) buildZone(zc *config.ZoneConfig) (*Zone, error) {
	ds, err := dataset.Load(zc.Type, zc.Files, s.defaultTTL, false)
	if err != nil {
		return nil, fmt.Errorf("load dataset: %w", err)
	}
	slog.Info("zone loaded", "zone", zc.Name, "records", ds.Count())

	var zoneACL *acl.ACL
	if len(zc.ACLRule.Allow) > 0 || len(zc.ACLRule.Deny) > 0 {
		zoneACL, err = acl.FromRules(zc.ACLRule.Allow, zc.ACLRule.Deny)
		if err != nil {
			return nil, fmt.Errorf("parse inline ACL: %w", err)
		}
		slog.Info("loaded inline ACL", "zone", zc.Name, "allow", len(zoneACL.Allow), "deny", len(zoneACL.Deny))
	} else if zc.ACL != "" {
		zoneACL, err = acl.LoadACL(zc.ACL)
		if err != nil {
			return nil, fmt.Errorf("load ACL file: %w", err)
		}
		slog.Info("loaded ACL file", "zone", zc.Name, "file", zc.ACL)
	}

	soaConfig := zc.SOA
	if len(zc.NS) > 0 && soaConfig.MName == "" {
		soaConfig.MName = zc.NS[0]
	}
	if soaConfig.Refresh == 0 {
		soaConfig.Refresh = s.soaRefresh
	}
	if soaConfig.Retry == 0 {
		soaConfig.Retry = s.soaRetry
	}
	if soaConfig.Expire == 0 {
		soaConfig.Expire = s.soaExpire
	}
	if soaConfig.Minimum == 0 {
		soaConfig.Minimum = s.soaMinimum
	}

	var soaPtr *config.SOAConfig
	if soaConfig.MName != "" && soaConfig.RName != "" {
		soaPtr = &soaConfig
	}

	return &Zone{
		name:     zc.Name,
		dataType: zc.Type,
		files:    zc.Files,
		dataset:  ds,
		acl:      zoneACL,
		ns:       zc.NS,
		soa:      soaPtr,
	}, nil
}

func (s *Server) loadZones(cfg *config.Config) error {
	newZones := make(map[string]*Zone)
	var failedZones []string

	for i := range cfg.Zones {
		zc := &cfg.Zones[i]
		slog.Info("loading zone", "zone", zc.Name, "type", zc.Type, "files", zc.Files)

		z, err := s.buildZone(zc)
		if err != nil {
			slog.Error("failed to load zone", "zone", zc.Name, "error", err)
			failedZones = append(failedZones, zc.Name)
			continue
		}
		newZones[zc.Name] = z
	}

	s.zonesMu.Lock()
	s.zones = newZones
	s.zonesMu.Unlock()

	if len(newZones) == 0 && len(cfg.Zones) > 0 && s.ConfigPath != "" {
		return fmt.Errorf("failed to load any zones (loaded 0/%d)", len(cfg.Zones))
	}

	if len(failedZones) > 0 {
		slog.Warn("failed to load zones", "count", len(failedZones), "zones", failedZones)
	}

	return nil
}

// Reload reloads all zones from the current configuration.
func (s *Server) Reload() error {
	cfg := s.currentConfig()
	if cfg == nil {
		return nil
	}
	return s.loadZones(cfg)
}

// ReloadFile reloads only the zones that reference changedFile.
func (s *Server) ReloadFile(changedFile string) error {
	cfg := s.currentConfig()
	if cfg == nil {
		return nil
	}

	cleanChanged := filepath.Clean(changedFile)

	var affectedZones []*config.ZoneConfig
	seen := make(map[string]struct{})
	for i := range cfg.Zones {
		zc := &cfg.Zones[i]
		matched := false
		for _, file := range zc.Files {
			if cleanZoneFile(file) == cleanChanged {
				matched = true
				break
			}
		}
		if !matched && zc.ACL != "" && filepath.Clean(zc.ACL) == cleanChanged {
			matched = true
		}
		if matched {
			if _, exists := seen[zc.Name]; !exists {
				seen[zc.Name] = struct{}{}
				affectedZones = append(affectedZones, zc)
			}
		}
	}

	if len(affectedZones) == 0 {
		slog.Debug("no zones affected by file change", "file", changedFile)
		return nil
	}

	for _, zc := range affectedZones {
		slog.Info("reloading zone", "zone", zc.Name, "type", zc.Type, "files", zc.Files)

		newZone, err := s.buildZone(zc)
		if err != nil {
			slog.Error("failed to reload zone", "zone", zc.Name, "error", err)
			continue
		}

		s.zonesMu.Lock()
		s.zones[zc.Name] = newZone
		s.zonesMu.Unlock()
	}

	return nil
}

// handleConfigReload is called by config.Manager when the config file changes.
func (s *Server) handleConfigReload(newCfg *config.Config, changes config.ZoneChanges) error {
	oldCfg := s.currentConfig()

	s.cfgMu.Lock()
	s.cfg = newCfg
	s.cfgMu.Unlock()

	if changes.ServerChanged && oldCfg != nil && oldCfg.Server.Bind != newCfg.Server.Bind {
		slog.Info("bind address changed (requires restart)", "old", oldCfg.Server.Bind, "new", newCfg.Server.Bind)
	}

	for _, zoneName := range changes.Removed {
		s.zonesMu.Lock()
		delete(s.zones, zoneName)
		s.zonesMu.Unlock()
		slog.Info("zone unloaded", "zone", zoneName)
	}

	changedZones := make([]string, 0, len(changes.Added)+len(changes.Updated))
	changedZones = append(changedZones, changes.Added...)
	changedZones = append(changedZones, changes.Updated...)

	for _, zoneName := range changedZones {
		var zc *config.ZoneConfig
		for i := range newCfg.Zones {
			if newCfg.Zones[i].Name == zoneName {
				zc = &newCfg.Zones[i]
				break
			}
		}
		if zc == nil {
			slog.Error("zone not found in config", "zone", zoneName)
			continue
		}

		slog.Info("loading zone", "zone", zc.Name, "type", zc.Type, "files", zc.Files)
		newZone, err := s.buildZone(zc)
		if err != nil {
			slog.Error("failed to load zone (keeping existing zone)", "zone", zc.Name, "error", err)
			continue
		}

		s.zonesMu.Lock()
		s.zones[zoneName] = newZone
		s.zonesMu.Unlock()

		if slices.Contains(changes.Added, zoneName) {
			slog.Info("zone loaded", "zone", zoneName)
		} else {
			slog.Info("zone reloaded", "zone", zoneName)
		}
	}

	if s.autoReload && s.watcher != nil {
		if err := s.updateFileWatcher(newCfg); err != nil {
			slog.Error("failed to update file watcher", "error", err)
		}
	}

	return nil
}

// LocalAddr returns the bound UDP listener address, or nil if not listening.
func (s *Server) LocalAddr() net.Addr {
	s.listenerMu.RLock()
	defer s.listenerMu.RUnlock()
	if s.listener == nil {
		return nil
	}
	return s.listener.LocalAddr()
}

// ListenAndServe binds the UDP socket and serves incoming DNS queries until Shutdown is called.
func (s *Server) ListenAndServe() error {
	bindAddr := "0.0.0.0:53"
	if cfg := s.currentConfig(); cfg != nil && cfg.Server.Bind != "" {
		bindAddr = cfg.Server.Bind
	}

	addr, err := net.ResolveUDPAddr("udp", bindAddr)
	if err != nil {
		return err
	}

	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}

	s.listenerMu.Lock()
	s.listener = conn
	s.listenerMu.Unlock()

	defer func() {
		s.listenerMu.Lock()
		if s.listener == conn {
			s.listener = nil
		}
		s.listenerMu.Unlock()
		_ = conn.Close()
	}()

	if s.Ready != nil {
		close(s.Ready)
	}

	slog.Info("listening on", "address", conn.LocalAddr().String())

	bufSize := s.udpBufferSize
	if bufSize <= 0 {
		bufSize = 512
	}
	readTimeout := s.readTimeout
	if readTimeout <= 0 {
		readTimeout = time.Second
	}

	buf := make([]byte, bufSize)
	for !s.done.Load() {
		if deadlineErr := conn.SetReadDeadline(time.Now().Add(readTimeout)); deadlineErr != nil {
			if s.done.Load() {
				break
			}
			slog.Error("set read deadline error", "error", deadlineErr)
			continue
		}

		n, remoteAddr, readErr := conn.ReadFromUDP(buf)
		if readErr != nil {
			if s.done.Load() {
				break
			}
			var netErr net.Error
			if errors.As(readErr, &netErr) && netErr.Timeout() {
				continue
			}
			slog.Error("read error", "error", readErr)
			continue
		}

		packet := make([]byte, n)
		copy(packet, buf[:n])

		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleRequest(conn, packet, remoteAddr)
		}()
	}

	return nil
}

func (s *Server) handleRequest(conn *net.UDPConn, data []byte, remoteAddr *net.UDPAddr) {
	startTime := time.Now()

	msg, err := dns.ParseMessage(data)
	if err != nil {
		slog.Error("parse error", "error", err)
		s.metrics.RecordError("unknown", "parse_error")
		return
	}

	for _, q := range msg.Questions {
		slog.Debug("incoming query", "name", q.Name, "qtype", q.Type, "from", remoteAddr.IP)
	}

	// Only handle queries.
	if msg.Header.QR {
		return
	}

	if msg.Header.OpCode != 0 {
		response := dns.BuildResponse(msg.Header, msg.Questions, nil, dns.RCodeNotImp)
		if _, writeErr := conn.WriteToUDP(response, remoteAddr); writeErr != nil && !s.done.Load() {
			slog.Error("write error", "error", writeErr)
			s.metrics.RecordError("unknown", "write_error")
		}
		return
	}

	var answers []dns.ResourceRecord
	rcode := uint8(dns.RCodeNoError)

	for _, q := range msg.Questions {
		qAnswers, qRcode := s.queryZones(remoteAddr.IP, q.Name, q.Type)
		answers = append(answers, qAnswers...)
		if qRcode != dns.RCodeNoError {
			rcode = qRcode
		}
		s.metrics.RecordQuery("all", strconv.Itoa(int(q.Type)))
	}

	response := dns.BuildResponse(msg.Header, msg.Questions, answers, rcode)

	if _, writeErr := conn.WriteToUDP(response, remoteAddr); writeErr != nil && !s.done.Load() {
		slog.Error("write error", "error", writeErr)
		s.metrics.RecordError("unknown", "write_error")
	}

	latency := time.Since(startTime).Seconds() * 1000
	s.metrics.RecordLatency("all", latency)
}

func (s *Server) queryZones(remoteIP net.IP, name string, qtype uint16) ([]dns.ResourceRecord, uint8) {
	s.zonesMu.RLock()
	defer s.zonesMu.RUnlock()

	lowerName := strings.ToLower(name)
	if lowerName != "" && !strings.HasSuffix(lowerName, ".") {
		lowerName += "."
	}

	// Find the most specific matching zone using case-insensitive label-boundary matching.
	var matchedZone *Zone
	var matchedZoneName string
	var matchedZoneDot string
	var matchedLowerZoneDot string
	longestMatch := 0

	for zoneName, zone := range s.zones {
		zoneDot := zoneName
		if !strings.HasSuffix(zoneDot, ".") {
			zoneDot += "."
		}
		lowerZoneDot := strings.ToLower(zoneDot)

		if lowerName == lowerZoneDot || strings.HasSuffix(lowerName, "."+lowerZoneDot) {
			if len(lowerZoneDot) > longestMatch {
				matchedZone = zone
				matchedZoneName = zoneName
				matchedZoneDot = zoneDot
				matchedLowerZoneDot = lowerZoneDot
				longestMatch = len(lowerZoneDot)
			}
		}
	}

	if matchedZone == nil {
		slog.Debug("no matching zone", "name", name, "zones", len(s.zones))
		return nil, dns.RCodeNameErr
	}

	slog.Debug("zone matched", "query", name, "zone", matchedZoneDot)

	if matchedZone.acl != nil && !matchedZone.acl.AllowQuery(remoteIP) {
		slog.Info("query denied by ACL", "name", name, "ip", remoteIP)
		s.metrics.RecordError(matchedZoneName, "acl_denied")
		return nil, dns.RCodeRefused
	}

	isApex := lowerName == matchedLowerZoneDot
	if isApex {
		switch qtype {
		case dns.QueryTypeNS:
			answers := s.encodeZoneNS(matchedZone, matchedZoneDot)
			s.metrics.RecordResponse(matchedZoneName, len(answers) > 0)
			return answers, dns.RCodeNoError
		case dns.QueryTypeSOA:
			answers := s.encodeZoneSOA(matchedZone, matchedZoneDot)
			s.metrics.RecordResponse(matchedZoneName, len(answers) > 0)
			return answers, dns.RCodeNoError
		}
	}

	var queryName string
	if !isApex {
		queryName = strings.TrimSuffix(lowerName, "."+matchedLowerZoneDot)
	}

	result, err := matchedZone.dataset.Query(queryName, qtype)
	if err != nil {
		slog.Error("query error", "name", name, "zone", matchedZoneName, "error", err)
		s.metrics.RecordError(matchedZoneName, "query_error")
		return nil, dns.RCodeServFail
	}

	var answers []dns.ResourceRecord
	if isApex && qtype == dns.QueryTypeANY {
		answers = append(answers, s.encodeZoneNS(matchedZone, matchedZoneDot)...)
		answers = append(answers, s.encodeZoneSOA(matchedZone, matchedZoneDot)...)
	}

	if result == nil {
		if isApex {
			s.metrics.RecordResponse(matchedZoneName, len(answers) > 0)
			return answers, dns.RCodeNoError
		}
		slog.Debug("no match in zone", "name", name, "zone", matchedZoneName)
		s.metrics.RecordResponse(matchedZoneName, false)
		return nil, dns.RCodeNameErr
	}

	slog.Info("query result", "name", name, "zone", matchedZoneName, "qtype", qtype, "a", result.ARecord, "txt", result.TXTTemplate)
	s.metrics.RecordResponse(matchedZoneName, true)

	answers = append(answers, encodeQueryResult(name, qtype, result)...)
	return answers, dns.RCodeNoError
}

func (s *Server) encodeZoneNS(zone *Zone, zoneDot string) []dns.ResourceRecord {
	var answers []dns.ResourceRecord
	for _, ns := range zone.ns {
		if rrData, err := dns.EncodeName(ns); err == nil {
			answers = append(answers, dns.ResourceRecord{
				Name:  zoneDot,
				Type:  dns.QueryTypeNS,
				Class: dns.ClassIN,
				TTL:   s.defaultTTL,
				Data:  rrData,
			})
		}
	}
	return answers
}

func (s *Server) encodeZoneSOA(zone *Zone, zoneDot string) []dns.ResourceRecord {
	if zone.soa == nil {
		return nil
	}
	rrData, err := dns.EncodeSOA(
		zone.soa.MName,
		zone.soa.RName,
		zone.soa.Serial,
		zone.soa.Refresh,
		zone.soa.Retry,
		zone.soa.Expire,
		zone.soa.Minimum,
	)
	if err != nil {
		return nil
	}
	return []dns.ResourceRecord{{
		Name:  zoneDot,
		Type:  dns.QueryTypeSOA,
		Class: dns.ClassIN,
		TTL:   zone.soa.Minimum,
		Data:  rrData,
	}}
}

func encodeQueryResult(name string, qtype uint16, result *dataset.QueryResult) []dns.ResourceRecord {
	var answers []dns.ResourceRecord

	includeA := qtype == dns.QueryTypeA || qtype == dns.QueryTypeANY
	includeAAAA := qtype == dns.QueryTypeAAAA || qtype == dns.QueryTypeANY
	includeTXT := qtype == dns.QueryTypeTXT || qtype == dns.QueryTypeANY
	includeMX := qtype == dns.QueryTypeMX || qtype == dns.QueryTypeANY

	if includeA {
		aVals := result.ARecords
		if len(aVals) == 0 && result.ARecord != "" {
			aVals = []string{result.ARecord}
		}
		for _, val := range aVals {
			if ip := net.ParseIP(val); ip != nil {
				if rrData := dns.EncodeA(ip); rrData != nil {
					answers = append(answers, dns.ResourceRecord{
						Name:  name,
						Type:  dns.QueryTypeA,
						Class: dns.ClassIN,
						TTL:   result.TTL,
						Data:  rrData,
					})
				}
			}
		}
	}

	if includeAAAA {
		aaaaVals := result.AAAARecords
		if len(aaaaVals) == 0 && result.ARecord != "" {
			aaaaVals = []string{result.ARecord}
		}
		for _, val := range aaaaVals {
			if ip := net.ParseIP(val); ip != nil {
				if rrData := dns.EncodeAAAA(ip); rrData != nil {
					answers = append(answers, dns.ResourceRecord{
						Name:  name,
						Type:  dns.QueryTypeAAAA,
						Class: dns.ClassIN,
						TTL:   result.TTL,
						Data:  rrData,
					})
				}
			}
		}
	}

	if includeTXT {
		txtVals := result.TXTRecords
		if len(txtVals) == 0 && result.TXTTemplate != "" {
			txtVals = []string{result.TXTTemplate}
		}
		for _, val := range txtVals {
			if rrData := dns.EncodeTXT(val); rrData != nil {
				answers = append(answers, dns.ResourceRecord{
					Name:  name,
					Type:  dns.QueryTypeTXT,
					Class: dns.ClassIN,
					TTL:   result.TTL,
					Data:  rrData,
				})
			}
		}
	}

	if includeMX {
		for _, mx := range result.MXRecords {
			if rrData, err := dns.EncodeMX(mx.Preference, mx.Exchange); err == nil {
				answers = append(answers, dns.ResourceRecord{
					Name:  name,
					Type:  dns.QueryTypeMX,
					Class: dns.ClassIN,
					TTL:   result.TTL,
					Data:  rrData,
				})
			}
		}
	}

	return answers
}

// Shutdown gracefully shuts down the server, waiting for in-flight handlers up to shutdownTimeout.
func (s *Server) Shutdown() {
	s.shutdownOnce.Do(func() {
		slog.Info("initiating graceful shutdown", "timeout", s.shutdownTimeout)

		s.done.Store(true)

		s.listenerMu.Lock()
		if s.listener != nil {
			_ = s.listener.Close()
		}
		s.listenerMu.Unlock()

		s.reloadMu.Lock()
		if s.reloadTimer != nil {
			s.reloadTimer.Stop()
			s.reloadTimer = nil
		}
		s.pendingFiles = nil
		s.reloadMu.Unlock()

		if s.watcher != nil {
			_ = s.watcher.Close()
		}
		s.watchWg.Wait()

		if s.configMgr != nil {
			s.configMgr.Stop()
		}

		timeout := s.shutdownTimeout
		if timeout == 0 {
			timeout = 5 * time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()

		done := make(chan struct{})
		go func() {
			s.wg.Wait()
			close(done)
		}()

		select {
		case <-done:
			slog.Info("all in-flight requests completed")
		case <-ctx.Done():
			slog.Warn("shutdown timed out waiting for in-flight requests")
		}

		if s.metrics != nil {
			if err := s.metrics.Shutdown(ctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
				slog.Error("metrics server shutdown error", "error", err)
			}
		}
	})
}

func cleanZoneFile(file string) string {
	if idx := strings.Index(file, ":"); idx != -1 {
		file = file[idx+1:]
	}
	return filepath.Clean(file)
}

// initFileWatcher initializes the directory-based file system watcher for zone and ACL files.
func (s *Server) initFileWatcher(cfg *config.Config) error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("failed to create file watcher: %w", err)
	}
	s.watcher = watcher

	if updateErr := s.updateFileWatcher(cfg); updateErr != nil {
		_ = watcher.Close()
		s.watcher = nil
		return updateErr
	}

	s.watchWg.Add(1)
	go s.watchFiles()

	return nil
}

// updateFileWatcher synchronizes watched parent directories and tracked file paths with cfg.
func (s *Server) updateFileWatcher(cfg *config.Config) error {
	watchedFiles := make(map[string]struct{})
	shouldWatchDirs := make(map[string]struct{})

	for _, zc := range cfg.Zones {
		for _, file := range zc.Files {
			clean := cleanZoneFile(file)
			watchedFiles[clean] = struct{}{}
			shouldWatchDirs[filepath.Dir(clean)] = struct{}{}
		}
		if zc.ACL != "" {
			clean := filepath.Clean(zc.ACL)
			watchedFiles[clean] = struct{}{}
			shouldWatchDirs[filepath.Dir(clean)] = struct{}{}
		}
	}

	s.reloadMu.Lock()
	s.watchedFiles = watchedFiles
	s.reloadMu.Unlock()

	currentWatchMap := make(map[string]struct{})
	for _, dir := range s.watcher.WatchList() {
		currentWatchMap[filepath.Clean(dir)] = struct{}{}
	}

	for dir := range shouldWatchDirs {
		if _, exists := currentWatchMap[dir]; !exists {
			if err := s.watcher.Add(dir); err != nil {
				slog.Warn("failed to add directory to watcher", "dir", dir, "error", err)
			} else {
				slog.Info("now watching directory", "dir", dir)
			}
		}
	}

	for dir := range currentWatchMap {
		if _, needed := shouldWatchDirs[dir]; !needed {
			if err := s.watcher.Remove(dir); err != nil {
				slog.Warn("failed to remove directory from watcher", "dir", dir, "error", err)
			} else {
				slog.Info("stopped watching directory", "dir", dir)
			}
		}
	}

	return nil
}

// watchFiles monitors file system events in watched directories and schedules reloads for tracked files.
func (s *Server) watchFiles() {
	defer s.watchWg.Done()

	for {
		select {
		case event, ok := <-s.watcher.Events:
			if !ok {
				return
			}

			if !event.Has(fsnotify.Write) && !event.Has(fsnotify.Create) &&
				!event.Has(fsnotify.Remove) && !event.Has(fsnotify.Rename) {
				continue
			}

			cleanEvent := filepath.Clean(event.Name)
			s.reloadMu.Lock()
			_, tracked := s.watchedFiles[cleanEvent]
			s.reloadMu.Unlock()
			if !tracked {
				continue
			}

			slog.Info("detected file change", "file", cleanEvent, "op", event.Op)
			s.scheduleReload(cleanEvent)

		case err, ok := <-s.watcher.Errors:
			if !ok {
				return
			}
			slog.Error("file watcher error", "error", err)
		}
	}
}

// scheduleReload adds changedFile to the pending reload set and resets the debounce timer.
func (s *Server) scheduleReload(changedFile string) {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()

	if s.done.Load() {
		return
	}

	if s.pendingFiles == nil {
		s.pendingFiles = make(map[string]struct{})
	}
	s.pendingFiles[changedFile] = struct{}{}

	if s.reloadTimer != nil {
		s.reloadTimer.Stop()
	}

	s.reloadTimer = time.AfterFunc(s.reloadDebounce, s.flushPendingReloads)
}

func (s *Server) flushPendingReloads() {
	s.reloadMu.Lock()
	if s.done.Load() {
		s.reloadMu.Unlock()
		return
	}
	files := s.pendingFiles
	s.pendingFiles = make(map[string]struct{})
	s.reloadTimer = nil
	s.reloadMu.Unlock()

	for file := range files {
		slog.Info("reloading zones due to file changes", "file", file)
		startTime := time.Now()
		if err := s.ReloadFile(file); err != nil {
			slog.Error("failed to reload zones", "file", file, "error", err)
		} else {
			slog.Info("zones reloaded successfully", "file", file, "duration", time.Since(startTime))
		}
	}
}
