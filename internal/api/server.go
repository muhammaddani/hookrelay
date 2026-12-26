// Package api exposes the HookRelay REST API, Prometheus /metrics, and embedded Operations Dashboard.
package api

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/muhammaddani/hookrelay/internal/dispatcher"
	"github.com/muhammaddani/hookrelay/internal/ratelimit"
	"github.com/muhammaddani/hookrelay/internal/store"
)

// maxBodyBytes bounds how much of a request body is held in memory and stored per event.
const maxBodyBytes = 1 << 20

//go:embed ui/index.html
var uiFS embed.FS

// Server serves the HookRelay HTTP API, /metrics, and embedded UI.
type Server struct {
	store        *store.Store
	dispatcher   *dispatcher.Dispatcher
	limiter      *ratelimit.Limiter
	allowPrivate bool
	adminToken   string
	mux          *http.ServeMux
}

// NewServer wires HTTP endpoints around the store, worker dispatcher, and rate limiter.
// An empty adminToken disables admin access.
func NewServer(st *store.Store, disp *dispatcher.Dispatcher, lim *ratelimit.Limiter, allowPrivate bool, adminToken string) *Server {
	s := &Server{
		store:        st,
		dispatcher:   disp,
		limiter:      lim,
		allowPrivate: allowPrivate,
		adminToken:   adminToken,
		mux:          http.NewServeMux(),
	}
	s.routes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	s.mux.HandleFunc("/", s.handleIndex)
	s.mux.HandleFunc("/health", s.handleHealth)
	s.mux.HandleFunc("/metrics", s.adminOnly(s.handleMetrics))
	s.mux.HandleFunc("/api/v1/stats", s.adminOnly(s.handleStats))
	s.mux.HandleFunc("/api/v1/keys", s.adminOnly(s.handleKeys))
	s.mux.HandleFunc("/api/v1/keys/", s.adminOnly(s.handleKeyRevoke))
	s.mux.HandleFunc("/api/v1/endpoints", s.authed(s.handleEndpoints))
	s.mux.HandleFunc("/api/v1/events", s.authed(s.handleEvents))
	s.mux.HandleFunc("/api/v1/deliveries", s.authed(s.handleDeliveries))
	s.mux.HandleFunc("/api/v1/deliveries/", s.authed(s.handleDeliveryAction))
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	data, err := uiFS.ReadFile("ui/index.html")
	if err != nil {
		http.Error(w, "dashboard unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(data)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleStats(w http.ResponseWriter, _ *http.Request) {
	snap, err := s.store.SnapshotMetrics()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	attempts := s.dispatcher.Counters.TotalAttempts.Load()
	var avgLatency float64
	if attempts > 0 {
		avgLatency = float64(s.dispatcher.Counters.TotalLatencyMs.Load()) / float64(attempts)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"store":          snap,
		"attempts":       attempts,
		"avg_latency_ms": avgLatency,
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	snap, _ := s.store.SnapshotMetrics()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = fmt.Fprintf(w, "# HELP hookrelay_endpoints_total Registered webhook endpoints.\n")
	_, _ = fmt.Fprintf(w, "# TYPE hookrelay_endpoints_total gauge\n")
	_, _ = fmt.Fprintf(w, "hookrelay_endpoints_total %d\n", snap.TotalEndpoints)
	_, _ = fmt.Fprintf(w, "# HELP hookrelay_events_ingested_total Total unique events ingested.\n")
	_, _ = fmt.Fprintf(w, "# TYPE hookrelay_events_ingested_total counter\n")
	_, _ = fmt.Fprintf(w, "hookrelay_events_ingested_total %d\n", snap.TotalEvents)
	_, _ = fmt.Fprintf(w, "# HELP hookrelay_deliveries_status Current deliveries by status.\n")
	_, _ = fmt.Fprintf(w, "# TYPE hookrelay_deliveries_status gauge\n")
	for st, cnt := range snap.ByStatus {
		_, _ = fmt.Fprintf(w, "hookrelay_deliveries_status{status=%q} %d\n", st, cnt)
	}
	_, _ = fmt.Fprintf(w, "# HELP hookrelay_delivery_attempts_total Total outbound HTTP webhook attempts.\n")
	_, _ = fmt.Fprintf(w, "# TYPE hookrelay_delivery_attempts_total counter\n")
	_, _ = fmt.Fprintf(w, "hookrelay_delivery_attempts_total %d\n", s.dispatcher.Counters.TotalAttempts.Load())
	_, _ = fmt.Fprintf(w, "# HELP hookrelay_delivery_latency_ms_sum Cumulative outbound delivery latency in ms.\n")
	_, _ = fmt.Fprintf(w, "# TYPE hookrelay_delivery_latency_ms_sum counter\n")
	_, _ = fmt.Fprintf(w, "hookrelay_delivery_latency_ms_sum %d\n", s.dispatcher.Counters.TotalLatencyMs.Load())
}

func (s *Server) handleEndpoints(w http.ResponseWriter, r *http.Request, p principal) {
	switch r.Method {
	case http.MethodGet:
		tenantID, ok := p.scope(r.URL.Query().Get("tenant_id"))
		if !ok {
			writeWrongTenant(w)
			return
		}
		eps, err := s.store.ListEndpoints(tenantID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"endpoints": eps})

	case http.MethodPost:
		var body struct {
			TenantID    string   `json:"tenant_id"`
			URL         string   `json:"url"`
			Secret      string   `json:"secret"`
			EventTypes  []string `json:"event_types"`
			MaxAttempts int      `json:"max_attempts"`
		}
		if !decodeBody(w, r, &body) {
			return
		}
		tenantID, ok := p.scope(body.TenantID)
		if !ok {
			writeWrongTenant(w)
			return
		}
		body.TenantID = tenantID
		if strings.TrimSpace(body.TenantID) == "" || strings.TrimSpace(body.URL) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "tenant_id and url are required"})
			return
		}
		if err := dispatcher.ValidateDestinationURL(body.URL, s.allowPrivate); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		ep, err := s.store.CreateEndpoint(store.Endpoint{
			TenantID:    body.TenantID,
			URL:         body.URL,
			Secret:      body.Secret,
			EventTypes:  body.EventTypes,
			MaxAttempts: body.MaxAttempts,
		})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, ep)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		TenantID  string          `json:"tenant_id"`
		EventType string          `json:"event_type"`
		Payload   json.RawMessage `json:"payload"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	tenantID, ok := p.scope(body.TenantID)
	if !ok {
		writeWrongTenant(w)
		return
	}
	body.TenantID = tenantID
	if strings.TrimSpace(body.TenantID) == "" || strings.TrimSpace(body.EventType) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "tenant_id and event_type are required"})
		return
	}
	if len(body.Payload) == 0 {
		body.Payload = json.RawMessage(`{}`)
	}

	if s.limiter != nil {
		allowed, remaining, retryAfter := s.limiter.Allow(body.TenantID)
		w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
		if !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			writeJSON(w, http.StatusTooManyRequests, map[string]string{
				"error": "tenant event rate limit exceeded",
			})
			return
		}
	}

	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	ev, deliveries, deduplicated, err := s.store.IngestEvent(store.Event{
		TenantID:       body.TenantID,
		EventType:      body.EventType,
		IdempotencyKey: idemKey,
		Payload:        string(body.Payload),
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	if !deduplicated && len(deliveries) > 0 && s.dispatcher != nil {
		s.dispatcher.Wake()
	}

	statusCode := http.StatusCreated
	if deduplicated {
		statusCode = http.StatusOK
	}
	writeJSON(w, statusCode, map[string]any{
		"event":        ev,
		"deduplicated": deduplicated,
		"enqueued":     len(deliveries),
		"deliveries":   deliveries,
	})
}

func (s *Server) handleDeliveries(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tenantID, ok := p.scope(r.URL.Query().Get("tenant_id"))
	if !ok {
		writeWrongTenant(w)
		return
	}
	list, err := s.store.ListDeliveries(tenantID, r.URL.Query().Get("status"), 100)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deliveries": list})
}

func (s *Server) handleDeliveryAction(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	trimmed := strings.TrimPrefix(r.URL.Path, "/api/v1/deliveries/")
	parts := strings.Split(trimmed, "/")
	if len(parts) != 2 || parts[1] != "replay" {
		http.Error(w, "expected POST /api/v1/deliveries/{id}/replay", http.StatusBadRequest)
		return
	}

	dlv, err := s.store.ReplayDeadLetter(parts[0], p.tenantID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "dead-letter delivery not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if s.dispatcher != nil {
		s.dispatcher.Wake()
	}
	writeJSON(w, http.StatusAccepted, dlv)
}

// decodeBody decodes a JSON request body of at most maxBodyBytes into v. On failure it writes the
// error response and returns false.
func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes)).Decode(v)
	var tooLarge *http.MaxBytesError
	switch {
	case err == nil:
		return true
	case errors.As(err, &tooLarge):
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{
			"error": fmt.Sprintf("request body exceeds %d bytes", maxBodyBytes),
		})
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
