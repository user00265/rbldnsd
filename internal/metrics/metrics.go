// Copyright (c) 2024 Elisamuel Resto Donate <sam@samresto.dev>
// SPDX-License-Identifier: MIT

// Package metrics implements OpenTelemetry and Prometheus metrics collection.
// It tracks query counts, response times, and error rates per zone.
package metrics

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	promclient "github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/prometheus"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
)

// Metrics manages OpenTelemetry and Prometheus metric collection.
type Metrics struct {
	OTELEndpoint       string
	PrometheusEndpoint string
	ListenAddr         string

	meterProvider    *sdkmetric.MeterProvider
	queryCounter     metric.Int64Counter
	responseCounter  metric.Int64Counter
	errorCounter     metric.Int64Counter
	latencyRecorder  metric.Float64Histogram
	prometheusServer *http.Server
}

// Start initializes configured metric exporters, instruments, and the Prometheus HTTP server.
func (m *Metrics) Start(ctx context.Context) error {
	if m == nil || (m.OTELEndpoint == "" && m.PrometheusEndpoint == "") {
		return nil
	}

	var readers []sdkmetric.Reader
	var promRegistry *promclient.Registry

	if m.OTELEndpoint != "" {
		exporter, err := otlpmetrichttp.New(ctx,
			otlpmetrichttp.WithEndpoint(m.OTELEndpoint),
			otlpmetrichttp.WithInsecure(),
		)
		if err != nil {
			slog.Warn("failed to create OTLP exporter", "error", err)
		} else {
			readers = append(readers, sdkmetric.NewPeriodicReader(exporter))
			slog.Info("OTLP exporter configured", "endpoint", m.OTELEndpoint)
		}
	}

	if m.PrometheusEndpoint != "" {
		promRegistry = promclient.NewRegistry()
		promExporter, err := prometheus.New(prometheus.WithRegisterer(promRegistry))
		if err != nil {
			slog.Warn("failed to create Prometheus exporter", "error", err)
		} else {
			readers = append(readers, promExporter)
			slog.Info("Prometheus exporter configured", "endpoint", m.PrometheusEndpoint)
		}
	}

	if len(readers) == 0 {
		slog.Warn("no metric exporters configured")
		return nil
	}

	opts := make([]sdkmetric.Option, 0, len(readers))
	for _, reader := range readers {
		opts = append(opts, sdkmetric.WithReader(reader))
	}

	meterProvider := sdkmetric.NewMeterProvider(opts...)
	otel.SetMeterProvider(meterProvider)
	m.meterProvider = meterProvider

	meter := meterProvider.Meter("rbldnsd")

	queryCounter, err := meter.Int64Counter(
		"rbldnsd.queries.total",
		metric.WithDescription("Total DNS queries"),
	)
	if err != nil {
		return fmt.Errorf("failed to create query counter: %w", err)
	}

	responseCounter, err := meter.Int64Counter(
		"rbldnsd.responses.total",
		metric.WithDescription("Total DNS responses"),
	)
	if err != nil {
		return fmt.Errorf("failed to create response counter: %w", err)
	}

	errorCounter, err := meter.Int64Counter(
		"rbldnsd.errors.total",
		metric.WithDescription("Total errors"),
	)
	if err != nil {
		return fmt.Errorf("failed to create error counter: %w", err)
	}

	latencyRecorder, err := meter.Float64Histogram(
		"rbldnsd.query.latency_ms",
		metric.WithDescription("Query latency in milliseconds"),
	)
	if err != nil {
		return fmt.Errorf("failed to create latency recorder: %w", err)
	}

	m.queryCounter = queryCounter
	m.responseCounter = responseCounter
	m.errorCounter = errorCounter
	m.latencyRecorder = latencyRecorder

	if m.PrometheusEndpoint != "" && promRegistry != nil {
		if startErr := m.startPrometheusServer(ctx, promRegistry); startErr != nil {
			_ = m.meterProvider.Shutdown(ctx)
			m.meterProvider = nil
			return startErr
		}
	}

	return nil
}

// RecordQuery records a DNS query.
func (m *Metrics) RecordQuery(zone string, qtype string) {
	if m == nil || m.queryCounter == nil {
		return
	}

	m.queryCounter.Add(context.Background(), 1,
		metric.WithAttributes(
			attribute.String("zone", zone),
			attribute.String("qtype", qtype),
		),
	)
}

// RecordResponse records a DNS response.
func (m *Metrics) RecordResponse(zone string, found bool) {
	if m == nil || m.responseCounter == nil {
		return
	}

	m.responseCounter.Add(context.Background(), 1,
		metric.WithAttributes(
			attribute.String("zone", zone),
			attribute.Bool("found", found),
		),
	)
}

// RecordError records an error.
func (m *Metrics) RecordError(zone string, errType string) {
	if m == nil || m.errorCounter == nil {
		return
	}

	m.errorCounter.Add(context.Background(), 1,
		metric.WithAttributes(
			attribute.String("zone", zone),
			attribute.String("type", errType),
		),
	)
}

// RecordLatency records query latency in milliseconds.
func (m *Metrics) RecordLatency(zone string, latencyMs float64) {
	if m == nil || m.latencyRecorder == nil {
		return
	}

	m.latencyRecorder.Record(context.Background(), latencyMs,
		metric.WithAttributes(
			attribute.String("zone", zone),
		),
	)
}

// startPrometheusServer binds the listener synchronously and serves Prometheus metrics.
func (m *Metrics) startPrometheusServer(ctx context.Context, registry *promclient.Registry) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", m.PrometheusEndpoint)
	if err != nil {
		return fmt.Errorf("failed to listen on Prometheus endpoint %q: %w", m.PrometheusEndpoint, err)
	}

	m.ListenAddr = ln.Addr().String()

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{}))

	m.prometheusServer = &http.Server{
		Addr:              m.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
	}

	go func() {
		slog.Info("Starting Prometheus metrics server", "endpoint", m.ListenAddr+"/metrics")
		if serveErr := m.prometheusServer.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			slog.Error("Prometheus metrics server error", "error", serveErr)
		}
	}()

	return nil
}

// Shutdown gracefully shuts down the Prometheus HTTP server and the OpenTelemetry meter provider.
func (m *Metrics) Shutdown(ctx context.Context) error {
	if m == nil {
		return nil
	}

	var errs []error
	if m.prometheusServer != nil {
		if err := m.prometheusServer.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if m.meterProvider != nil {
		if err := m.meterProvider.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}
