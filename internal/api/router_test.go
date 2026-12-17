package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"netmap/internal/db"
	"netmap/internal/model"
	"netmap/internal/scanner"
)

func setupTestServer(t *testing.T, mock bool) (*db.Store, http.Handler) {
	t.Helper()
	store, err := db.Open(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	if mock {
		if err := scanner.SeedMockData(store); err != nil {
			t.Fatalf("seed mock data: %v", err)
		}
	}
	broker := NewBroker()
	return store, NewRouter(store, broker, mock)
}

func TestHealthAndTopologyEndpoints(t *testing.T) {
	_, handler := setupTestServer(t, true)

	// Health
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on health, got %d", rec.Code)
	}

	// Topology
	req = httptest.NewRequest(http.MethodGet, "/api/topology", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on topology, got %d", rec.Code)
	}
	var topo model.TopologyResponse
	if err := json.NewDecoder(rec.Body).Decode(&topo); err != nil {
		t.Fatalf("decode topology: %v", err)
	}
	if len(topo.Nodes) < 10 || len(topo.Edges) < 10 {
		t.Fatalf("expected populated mock topology, got %d nodes, %d edges", len(topo.Nodes), len(topo.Edges))
	}

	// Device detail
	req = httptest.NewRequest(http.MethodGet, "/api/devices/dev-192-168-1-2", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on device detail, got %d", rec.Code)
	}
	var detail model.DeviceDetailResponse
	if err := json.NewDecoder(rec.Body).Decode(&detail); err != nil {
		t.Fatalf("decode device detail: %v", err)
	}
	if !detail.Device.SNMPEnabled || len(detail.Device.Interfaces) == 0 || len(detail.Links) == 0 {
		t.Fatalf("expected SNMP interfaces & links on switch, got %+v", detail)
	}
}

func TestStartMockScan(t *testing.T) {
	_, handler := setupTestServer(t, true)

	body, _ := json.Marshal(model.ScanRequest{
		CIDRs: []string{"192.168.1.0/24"},
		SNMP:  model.SNMPConfig{Enabled: true, Version: "2c", Community: "public"},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/scans", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Wait briefly for mock scan goroutine to finish cleanly before test cleanup closes :memory: DB
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		hReq := httptest.NewRequest(http.MethodGet, "/api/health", nil)
		hRec := httptest.NewRecorder()
		handler.ServeHTTP(hRec, hReq)
		var state map[string]any
		_ = json.NewDecoder(hRec.Body).Decode(&state)
		if running, _ := state["scan_running"].(bool); !running {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("mock scan did not complete within 5s")
}
