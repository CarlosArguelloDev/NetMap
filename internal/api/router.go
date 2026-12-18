// Package api implements the REST HTTP router and SSE event broker for NetMap.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"netmap/internal/db"
	"netmap/internal/model"
	"netmap/internal/scanner"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

// Server holds dependencies for the REST and SSE HTTP handlers.
type Server struct {
	store    *db.Store
	broker   *Broker
	mockMode bool

	scanMu      sync.Mutex
	scanRunning bool
}

// NewRouter constructs the chi HTTP router for all REST, SSE, and optional SPA static endpoints.
func NewRouter(store *db.Store, broker *Broker, mockMode bool, staticFS ...fs.FS) http.Handler {
	s := &Server{
		store:    store,
		broker:   broker,
		mockMode: mockMode,
	}

	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Use(corsMiddleware)

	r.Get("/api/health", s.handleHealth)
	r.Post("/api/scans", s.handleStartScan)
	r.Get("/api/scans/latest", s.handleLatestScan)
	r.Get("/api/topology", s.handleGetTopology)
	r.Delete("/api/topology", s.handleClearTopology)
	r.Get("/api/devices/{id}", s.handleGetDevice)
	r.Get("/api/events", broker.ServeHTTP)

	if len(staticFS) > 0 && staticFS[0] != nil {
		spa := newSPAHandler(staticFS[0])
		r.NotFound(spa.ServeHTTP)
	}

	return r
}

// newSPAHandler serves static frontend assets from assets and falls back to index.html for SPA routes.
func newSPAHandler(assets fs.FS) http.Handler {
	fileServer := http.FileServer(http.FS(assets))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") {
			writeError(w, http.StatusNotFound, "endpoint not found")
			return
		}

		cleanPath := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if cleanPath != "" && cleanPath != "." {
			if info, err := fs.Stat(assets, cleanPath); err == nil && !info.IsDir() {
				fileServer.ServeHTTP(w, r)
				return
			}
		}

		indexBytes, err := fs.ReadFile(assets, "index.html")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(indexBytes)
	})
}

// corsMiddleware sets permissive CORS headers for local Vite development and API consumers.
func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// handleHealth reports server readiness, mock mode status, and whether a scan is active.
func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	s.scanMu.Lock()
	running := s.scanRunning
	s.scanMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"status":       "ok",
		"mock_mode":    s.mockMode,
		"scan_running": running,
	})
}

// handleStartScan validates CIDR/SNMP inputs and launches an asynchronous discovery job.
func (s *Server) handleStartScan(w http.ResponseWriter, r *http.Request) {
	var req model.ScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	cidrs := make([]string, 0, len(req.CIDRs))
	for _, raw := range req.CIDRs {
		for _, part := range strings.Split(raw, ",") {
			p := strings.TrimSpace(part)
			if p != "" {
				cidrs = append(cidrs, p)
			}
		}
	}
	if len(cidrs) == 0 {
		writeError(w, http.StatusBadRequest, "at least one CIDR is required")
		return
	}
	if !s.mockMode {
		if _, err := scanner.ExpandCIDRs(cidrs); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	s.scanMu.Lock()
	if s.scanRunning {
		s.scanMu.Unlock()
		writeError(w, http.StatusConflict, "a scan is already running")
		return
	}
	s.scanRunning = true
	s.scanMu.Unlock()

	scan := model.Scan{
		ID:          fmt.Sprintf("scan-%d", time.Now().UTC().UnixNano()),
		CIDRs:       cidrs,
		Status:      "running",
		SNMPEnabled: req.SNMP.Enabled,
		StartedAt:   time.Now().UTC(),
	}
	if err := s.store.CreateScan(scan); err != nil {
		s.setScanRunning(false)
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	go func() {
		defer s.setScanRunning(false)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()

		if s.mockMode {
			scanner.RunMockScan(ctx, s.store, scan, req.SNMP, s.broker.Publish)
		} else {
			scanner.RunScan(ctx, s.store, scan, req.SNMP, s.broker.Publish)
		}
	}()

	writeJSON(w, http.StatusAccepted, scan)
}

// setScanRunning safely updates the active scan flag under scanMu.
func (s *Server) setScanRunning(v bool) {
	s.scanMu.Lock()
	s.scanRunning = v
	s.scanMu.Unlock()
}

// handleLatestScan returns the most recent scan record or null when no scans exist.
func (s *Server) handleLatestScan(w http.ResponseWriter, _ *http.Request) {
	scan, err := s.store.GetLatestScan()
	if errors.Is(err, db.ErrNotFound) {
		writeJSON(w, http.StatusOK, nil)
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, scan)
}

// handleGetTopology returns all discovered devices and links formatted for React Flow.
func (s *Server) handleGetTopology(w http.ResponseWriter, _ *http.Request) {
	devices, err := s.store.ListDevices()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	links, err := s.store.ListLinks()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	nodes := make([]model.TopologyNode, 0, len(devices))
	for i, d := range devices {
		nodes = append(nodes, model.TopologyNode{
			ID:       d.ID,
			Type:     "device",
			Position: map[string]int{"x": (i % 4) * 260, "y": (i / 4) * 140},
			Data:     d,
		})
	}

	edges := make([]model.TopologyEdge, 0, len(links))
	for _, l := range links {
		edges = append(edges, model.TopologyEdge{
			ID:     l.ID,
			Source: l.SourceID,
			Target: l.TargetID,
			Type:   "topology",
			Data: model.LinkData{
				SourcePort: l.SourcePort,
				TargetPort: l.TargetPort,
				LinkType:   l.LinkType,
			},
		})
	}

	s.scanMu.Lock()
	running := s.scanRunning
	s.scanMu.Unlock()

	var suggested []string
	if !s.mockMode {
		suggested = scanner.DetectLocalCIDRs()
	}

	writeJSON(w, http.StatusOK, model.TopologyResponse{
		Nodes: nodes,
		Edges: edges,
		Meta: model.TopologyMeta{
			MockMode:       s.mockMode,
			DeviceCount:    len(nodes),
			LinkCount:      len(edges),
			ScanRunning:    running,
			SuggestedCIDRs: suggested,
		},
	})
}

// handleGetDevice returns full device details, SNMP interfaces/neighbors, and connected links by ID.
func (s *Server) handleGetDevice(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	dev, err := s.store.GetDevice(id)
	if errors.Is(err, db.ErrNotFound) {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	links, err := s.store.ListLinksForDevice(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, model.DeviceDetailResponse{
		Device: dev,
		Links:  links,
	})
}

// handleClearTopology deletes all stored devices and links when no scan is running.
func (s *Server) handleClearTopology(w http.ResponseWriter, _ *http.Request) {
	s.scanMu.Lock()
	running := s.scanRunning
	s.scanMu.Unlock()
	if running {
		writeError(w, http.StatusConflict, "cannot clear topology while a scan is running")
		return
	}

	if err := s.store.ClearTopology(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.broker.Publish("topology_updated", map[string]any{
		"device_count": 0,
		"link_count":   0,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "cleared"})
}

// writeJSON serializes payload as JSON with the specified HTTP status code.
func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// writeError writes a standardized JSON error payload with the given HTTP status code.
func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
