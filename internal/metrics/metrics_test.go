package metrics

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestDisabledAndNilMetrics(t *testing.T) {
	ctx := t.Context()

	var nilMetrics *Metrics
	if err := nilMetrics.Start(ctx); err != nil {
		t.Fatalf("nil Start returned error: %v", err)
	}
	nilMetrics.RecordQuery("bl.example.com", "A")
	nilMetrics.RecordResponse("bl.example.com", true)
	nilMetrics.RecordError("bl.example.com", "parse")
	nilMetrics.RecordLatency("bl.example.com", 1.5)
	if err := nilMetrics.Shutdown(ctx); err != nil {
		t.Fatalf("nil Shutdown returned error: %v", err)
	}

	disabled := &Metrics{}
	if err := disabled.Start(ctx); err != nil {
		t.Fatalf("disabled Start returned error: %v", err)
	}
	disabled.RecordQuery("bl.example.com", "A")
	disabled.RecordResponse("bl.example.com", true)
	disabled.RecordError("bl.example.com", "parse")
	disabled.RecordLatency("bl.example.com", 2.5)
	if err := disabled.Shutdown(ctx); err != nil {
		t.Fatalf("disabled Shutdown returned error: %v", err)
	}
}

func TestPrometheusEndpoint(t *testing.T) {
	ctx := t.Context()

	m := &Metrics{
		PrometheusEndpoint: "127.0.0.1:0",
	}
	if err := m.Start(ctx); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	t.Cleanup(func() {
		if err := m.Shutdown(ctx); err != nil {
			t.Errorf("Shutdown failed: %v", err)
		}
	})

	if m.ListenAddr == "" {
		t.Fatal("expected ListenAddr to be populated after Start")
	}

	m.RecordQuery("bl.example.com", "A")
	m.RecordResponse("bl.example.com", true)
	m.RecordError("bl.example.com", "timeout")
	m.RecordLatency("bl.example.com", 3.25)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+m.ListenAddr+"/metrics", http.NoBody)
	if err != nil {
		t.Fatalf("failed to create request: %v", err)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /metrics failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected status 200, got %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("failed to read response body: %v", err)
	}

	if !strings.Contains(string(body), "rbldnsd_queries_total") {
		t.Errorf("expected response body to contain rbldnsd_queries_total, got:\n%s", string(body))
	}
}
