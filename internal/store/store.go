// Package store provides transactional persistence for endpoints, idempotent events, deliveries, and DLQ.
package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	_ "modernc.org/sqlite" // Pure-Go SQLite driver (zero CGO)
)

// DeliveryStatus tracks the state machine of a webhook delivery.
type DeliveryStatus string

const (
	StatusPending        DeliveryStatus = "PENDING"
	StatusInFlight       DeliveryStatus = "IN_FLIGHT"
	StatusDelivered      DeliveryStatus = "DELIVERED"
	StatusRetryScheduled DeliveryStatus = "RETRY_SCHEDULED"
	StatusDeadLetter     DeliveryStatus = "DEAD_LETTER"
)

// Endpoint represents a registered tenant webhook destination.
type Endpoint struct {
	ID          string    `json:"id"`
	TenantID    string    `json:"tenant_id"`
	URL         string    `json:"url"`
	Secret      string    `json:"secret,omitempty"` // returned only by CreateEndpoint
	EventTypes  []string  `json:"event_types"`
	MaxAttempts int       `json:"max_attempts"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
}

// Event represents an ingested domain event with optional idempotency key.
type Event struct {
	ID             string    `json:"id"`
	TenantID       string    `json:"tenant_id"`
	EventType      string    `json:"event_type"`
	IdempotencyKey string    `json:"idempotency_key,omitempty"`
	Payload        string    `json:"payload"`
	TraceID        string    `json:"trace_id"`
	CreatedAt      time.Time `json:"created_at"`
}

// Delivery represents one fan-out delivery attempt lifecycle to a specific Endpoint.
type Delivery struct {
	ID             string         `json:"id"`
	EventID        string         `json:"event_id"`
	EndpointID     string         `json:"endpoint_id"`
	TenantID       string         `json:"tenant_id"`
	EndpointURL    string         `json:"endpoint_url"`
	EventType      string         `json:"event_type"`
	Payload        string         `json:"payload"`
	TraceID        string         `json:"trace_id"`
	Status         DeliveryStatus `json:"status"`
	AttemptCount   int            `json:"attempt_count"`
	MaxAttempts    int            `json:"max_attempts"`
	LastStatusCode int            `json:"last_status_code,omitempty"`
	LastError      string         `json:"last_error,omitempty"`
	LastLatencyMs  int64          `json:"last_latency_ms,omitempty"`
	// NextAttemptAt is when the delivery is next due. While IN_FLIGHT it is the claim's
	// lease expiry, and it also identifies the claim: only its holder may record an outcome.
	NextAttemptAt time.Time `json:"next_attempt_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	CreatedAt     time.Time `json:"created_at"`
	// Recovered marks a claim taken over from a worker that never finished.
	Recovered bool `json:"-"`
	// EndpointSecret signs the webhook. Only ClaimDueDeliveries sets it, or SecretErr if it is unreadable.
	EndpointSecret string `json:"-"`
	SecretErr      error  `json:"-"`
}

// MetricsSnapshot summarizes operational counts for Prometheus and the dashboard.
type MetricsSnapshot struct {
	TotalEndpoints int            `json:"total_endpoints"`
	TotalEvents    int            `json:"total_events"`
	ByStatus       map[string]int `json:"by_status"`
}

// ErrNotFound is returned when an entity does not exist.
var ErrNotFound = errors.New("record not found")

// Store manages durable webhook state in SQLite (or Postgres-compatible SQL schema).
type Store struct {
	mu      sync.Mutex
	db      *sql.DB
	secrets sealer
}

// Open initializes the SQLite database, applies the schema, and encrypts endpoint secrets that are
// still in plain text. The key must have KeySize bytes and stay the same for the life of the database.
func Open(dsn string, key []byte) (*Store, error) {
	secrets, err := newSealer(key)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open store %q: %w", dsn, err)
	}
	db.SetMaxOpenConns(1)

	schema := `
	CREATE TABLE IF NOT EXISTS endpoints (
		id TEXT PRIMARY KEY,
		tenant_id TEXT NOT NULL,
		url TEXT NOT NULL,
		secret TEXT NOT NULL,
		event_types_json TEXT NOT NULL,
		max_attempts INTEGER NOT NULL DEFAULT 5,
		enabled INTEGER NOT NULL DEFAULT 1,
		created_at TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_endpoints_tenant ON endpoints(tenant_id);

	CREATE TABLE IF NOT EXISTS events (
		id TEXT PRIMARY KEY,
		tenant_id TEXT NOT NULL,
		event_type TEXT NOT NULL,
		idempotency_key TEXT,
		payload TEXT NOT NULL,
		trace_id TEXT NOT NULL,
		created_at TEXT NOT NULL,
		UNIQUE(tenant_id, idempotency_key)
	);

	CREATE TABLE IF NOT EXISTS deliveries (
		id TEXT PRIMARY KEY,
		event_id TEXT NOT NULL,
		endpoint_id TEXT NOT NULL,
		tenant_id TEXT NOT NULL,
		endpoint_url TEXT NOT NULL,
		endpoint_secret TEXT NOT NULL,
		event_type TEXT NOT NULL,
		payload TEXT NOT NULL,
		trace_id TEXT NOT NULL,
		status TEXT NOT NULL,
		attempt_count INTEGER NOT NULL DEFAULT 0,
		max_attempts INTEGER NOT NULL DEFAULT 5,
		last_status_code INTEGER NOT NULL DEFAULT 0,
		last_error TEXT NOT NULL DEFAULT '',
		last_latency_ms INTEGER NOT NULL DEFAULT 0,
		next_attempt_at TEXT NOT NULL,
		updated_at TEXT NOT NULL,
		created_at TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_deliveries_due ON deliveries(status, next_attempt_at);
	CREATE INDEX IF NOT EXISTS idx_deliveries_tenant ON deliveries(tenant_id, created_at DESC);

	CREATE TABLE IF NOT EXISTS api_keys (
		id TEXT PRIMARY KEY,
		tenant_id TEXT NOT NULL,
		key_hash TEXT NOT NULL UNIQUE,
		created_at TEXT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS settings (
		name TEXT PRIMARY KEY,
		value TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_deliveries_plain ON deliveries(id) WHERE ` + plainDeliveries + `;
	`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}
	s := &Store{db: db, secrets: secrets}
	if err := s.protectSecrets(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database handle.
func (s *Store) Close() error { return s.db.Close() }

// CreateEndpoint registers a new webhook destination.
func (s *Store) CreateEndpoint(ep Endpoint) (Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if ep.ID == "" {
		ep.ID = newID("ep")
	}
	if ep.Secret == "" {
		ep.Secret = "whsec_" + randomHex(24)
	}
	if ep.MaxAttempts <= 0 {
		ep.MaxAttempts = 5
	}
	if len(ep.EventTypes) == 0 {
		ep.EventTypes = []string{"*"}
	}
	ep.Enabled = true
	ep.CreatedAt = time.Now().UTC()

	sealed, err := s.secrets.seal(ep.Secret, ep.ID)
	if err != nil {
		return Endpoint{}, fmt.Errorf("encrypt endpoint secret: %w", err)
	}
	typesJSON, _ := json.Marshal(ep.EventTypes)
	_, err = s.db.Exec(
		`INSERT INTO endpoints (id, tenant_id, url, secret, event_types_json, max_attempts, enabled, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		ep.ID, ep.TenantID, ep.URL, sealed, string(typesJSON), ep.MaxAttempts, 1, ep.CreatedAt.Format(time.RFC3339Nano),
	)
	if err != nil {
		return Endpoint{}, fmt.Errorf("insert endpoint: %w", err)
	}
	return ep, nil
}

// ListEndpoints returns all registered endpoints (optionally filtered by tenantID), without their secrets.
func (s *Store) ListEndpoints(tenantID string) ([]Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var rows *sql.Rows
	var err error
	if tenantID != "" {
		rows, err = s.db.Query(
			`SELECT id, tenant_id, url, event_types_json, max_attempts, enabled, created_at
			 FROM endpoints WHERE tenant_id = ? ORDER BY created_at DESC`, tenantID,
		)
	} else {
		rows, err = s.db.Query(
			`SELECT id, tenant_id, url, event_types_json, max_attempts, enabled, created_at
			 FROM endpoints ORDER BY created_at DESC`,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Endpoint
	for rows.Next() {
		var ep Endpoint
		var typesRaw, createdRaw string
		var enabledInt int
		if err := rows.Scan(&ep.ID, &ep.TenantID, &ep.URL, &typesRaw, &ep.MaxAttempts, &enabledInt, &createdRaw); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(typesRaw), &ep.EventTypes)
		ep.Enabled = enabledInt == 1
		ep.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdRaw)
		out = append(out, ep)
	}
	return out, rows.Err()
}

// IngestEvent atomically persists an event (enforcing idempotency_key deduplication)
// and fans out PENDING deliveries to all matching enabled endpoints for the tenant.
func (s *Store) IngestEvent(ev Event) (Event, []Delivery, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return Event{}, nil, false, err
	}
	defer func() { _ = tx.Rollback() }()

	if ev.IdempotencyKey != "" {
		var existingID, existingType, existingPayload, existingTrace, existingCreated string
		row := tx.QueryRow(
			`SELECT id, event_type, payload, trace_id, created_at
			 FROM events WHERE tenant_id = ? AND idempotency_key = ?`,
			ev.TenantID, ev.IdempotencyKey,
		)
		if scanErr := row.Scan(&existingID, &existingType, &existingPayload, &existingTrace, &existingCreated); scanErr == nil {
			created, _ := time.Parse(time.RFC3339Nano, existingCreated)
			deduped := Event{
				ID:             existingID,
				TenantID:       ev.TenantID,
				EventType:      existingType,
				IdempotencyKey: ev.IdempotencyKey,
				Payload:        existingPayload,
				TraceID:        existingTrace,
				CreatedAt:      created,
			}
			return deduped, nil, true, nil
		}
	}

	now := time.Now().UTC()
	if ev.ID == "" {
		ev.ID = newID("evt")
	}
	if ev.TraceID == "" {
		ev.TraceID = randomHex(16)
	}
	ev.CreatedAt = now

	var idemParam any
	if ev.IdempotencyKey != "" {
		idemParam = ev.IdempotencyKey
	}

	_, err = tx.Exec(
		`INSERT INTO events (id, tenant_id, event_type, idempotency_key, payload, trace_id, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		ev.ID, ev.TenantID, ev.EventType, idemParam, ev.Payload, ev.TraceID, now.Format(time.RFC3339Nano),
	)
	if err != nil {
		return Event{}, nil, false, fmt.Errorf("insert event: %w", err)
	}

	epRows, err := tx.Query(
		`SELECT id, url, secret, event_types_json, max_attempts
		 FROM endpoints WHERE tenant_id = ? AND enabled = 1`,
		ev.TenantID,
	)
	if err != nil {
		return Event{}, nil, false, err
	}

	type matchedEP struct {
		id           string
		url          string
		sealedSecret string // valid for the delivery too, which has the same endpoint ID
		maxAttempts  int
	}
	var targets []matchedEP
	for epRows.Next() {
		var id, url, sealed, typesJSON string
		var maxAtt int
		if err := epRows.Scan(&id, &url, &sealed, &typesJSON, &maxAtt); err != nil {
			_ = epRows.Close()
			return Event{}, nil, false, err
		}
		var types []string
		_ = json.Unmarshal([]byte(typesJSON), &types)
		if matchesEventType(types, ev.EventType) {
			targets = append(targets, matchedEP{id: id, url: url, sealedSecret: sealed, maxAttempts: maxAtt})
		}
	}
	_ = epRows.Close()

	nowStr := now.Format(time.RFC3339Nano)
	var deliveries []Delivery
	for _, t := range targets {
		d := Delivery{
			ID:            newID("dlv"),
			EventID:       ev.ID,
			EndpointID:    t.id,
			TenantID:      ev.TenantID,
			EndpointURL:   t.url,
			EventType:     ev.EventType,
			Payload:       ev.Payload,
			TraceID:       ev.TraceID,
			Status:        StatusPending,
			AttemptCount:  0,
			MaxAttempts:   t.maxAttempts,
			NextAttemptAt: now,
			UpdatedAt:     now,
			CreatedAt:     now,
		}
		_, err = tx.Exec(
			`INSERT INTO deliveries
			 (id, event_id, endpoint_id, tenant_id, endpoint_url, endpoint_secret, event_type, payload, trace_id,
			  status, attempt_count, max_attempts, last_status_code, last_error, last_latency_ms, next_attempt_at, updated_at, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 0, '', 0, ?, ?, ?)`,
			d.ID, d.EventID, d.EndpointID, d.TenantID, d.EndpointURL, t.sealedSecret, d.EventType, d.Payload, d.TraceID,
			string(d.Status), d.MaxAttempts, nowStr, nowStr, nowStr,
		)
		if err != nil {
			return Event{}, nil, false, fmt.Errorf("insert delivery: %w", err)
		}
		deliveries = append(deliveries, d)
	}

	if err := tx.Commit(); err != nil {
		return Event{}, nil, false, err
	}
	return ev, deliveries, false, nil
}

// ClaimDueDeliveries atomically transitions up to limit due rows to IN_FLIGHT, leased until now+lease.
// IN_FLIGHT rows whose lease has expired are due again, so work held by a crashed process is recovered.
func (s *Store) ClaimDueDeliveries(now time.Time, limit int, lease time.Duration) ([]Delivery, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if limit <= 0 {
		limit = 10
	}
	nowStr := now.UTC().Format(time.RFC3339Nano)

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.Query(
		`SELECT `+deliveryColumns+`, endpoint_secret
		 FROM deliveries
		 WHERE status IN ('PENDING', 'RETRY_SCHEDULED', 'IN_FLIGHT') AND next_attempt_at <= ?
		 ORDER BY next_attempt_at ASC
		 LIMIT ?`,
		nowStr, limit,
	)
	if err != nil {
		return nil, err
	}

	var claimed []Delivery
	for rows.Next() {
		var sealed string
		d, err := scanDelivery(rows, &sealed)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		// One damaged row must not stop the queue, so the error travels with the delivery.
		d.EndpointSecret, d.SecretErr = s.secrets.open(sealed, d.EndpointID)
		claimed = append(claimed, d)
	}
	_ = rows.Close()

	leaseUntil := now.UTC().Add(lease)
	for i := range claimed {
		claimed[i].Recovered = claimed[i].Status == StatusInFlight
		claimed[i].Status = StatusInFlight
		claimed[i].NextAttemptAt = leaseUntil
		claimed[i].UpdatedAt = now.UTC()
		if _, err := tx.Exec(
			`UPDATE deliveries SET status = ?, next_attempt_at = ?, updated_at = ? WHERE id = ?`,
			string(StatusInFlight), leaseUntil.Format(time.RFC3339Nano), nowStr, claimed[i].ID,
		); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return claimed, nil
}

// RenewLease extends d's claim to until. It returns false if d is no longer held by this claim.
func (s *Store) RenewLease(d *Delivery, until time.Time) (bool, error) {
	held, err := s.updateClaimed(*d, StatusInFlight, d.AttemptCount, d.LastStatusCode, d.LastError, d.LastLatencyMs, until)
	if held {
		d.NextAttemptAt = until.UTC()
	}
	return held, err
}

// ReleaseClaim returns a claimed but unattempted delivery to the queue without using up an attempt.
func (s *Store) ReleaseClaim(d Delivery) error {
	status := StatusPending
	if d.AttemptCount > 0 {
		status = StatusRetryScheduled
	}
	_, err := s.updateClaimed(d, status, d.AttemptCount, d.LastStatusCode, d.LastError, d.LastLatencyMs, time.Now())
	return err
}

// MarkAttemptOutcome records the result of an HTTP dispatch attempt. It returns false, changing
// nothing, if the claim's lease expired and the delivery was taken over in the meantime.
func (s *Store) MarkAttemptOutcome(
	d Delivery,
	status DeliveryStatus,
	attemptCount int,
	statusCode int,
	lastErr string,
	latencyMs int64,
	nextAttempt time.Time,
) (bool, error) {
	return s.updateClaimed(d, status, attemptCount, statusCode, lastErr, latencyMs, nextAttempt)
}

// updateClaimed updates a delivery only while it is still held by the claim d was returned from.
func (s *Store) updateClaimed(
	d Delivery,
	status DeliveryStatus,
	attemptCount int,
	statusCode int,
	lastErr string,
	latencyMs int64,
	nextAttempt time.Time,
) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := s.db.Exec(
		`UPDATE deliveries
		 SET status = ?, attempt_count = ?, last_status_code = ?, last_error = ?, last_latency_ms = ?, next_attempt_at = ?, updated_at = ?
		 WHERE id = ? AND status = 'IN_FLIGHT' AND next_attempt_at = ?`,
		string(status), attemptCount, statusCode, lastErr, latencyMs, nextAttempt.UTC().Format(time.RFC3339Nano), nowStr,
		d.ID, d.NextAttemptAt.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	return affected == 1, err
}

// ReplayDeadLetter moves a DEAD_LETTER delivery back to PENDING for immediate re-dispatch.
// A non-empty tenantID limits it to that tenant's deliveries.
func (s *Store) ReplayDeadLetter(id, tenantID string) (Delivery, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)
	res, err := s.db.Exec(
		`UPDATE deliveries
		 SET status = 'PENDING', attempt_count = 0, last_error = '', next_attempt_at = ?, updated_at = ?
		 WHERE id = ? AND status = 'DEAD_LETTER' AND (? = '' OR tenant_id = ?)`,
		nowStr, nowStr, id, tenantID, tenantID,
	)
	if err != nil {
		return Delivery{}, err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return Delivery{}, ErrNotFound
	}

	row := s.db.QueryRow(
		`SELECT `+deliveryColumns+` FROM deliveries WHERE id = ?`, id,
	)
	return scanDelivery(row)
}

// ListDeliveries returns recent deliveries optionally filtered by tenant and status.
func (s *Store) ListDeliveries(tenantID, statusFilter string, limit int) ([]Delivery, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if limit <= 0 {
		limit = 100
	}
	query := `SELECT ` + deliveryColumns + ` FROM deliveries WHERE 1 = 1`
	var args []any
	if tenantID != "" {
		query += ` AND tenant_id = ?`
		args = append(args, tenantID)
	}
	if statusFilter != "" {
		query += ` AND status = ?`
		args = append(args, statusFilter)
	}
	rows, err := s.db.Query(query+` ORDER BY created_at DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Delivery
	for rows.Next() {
		d, err := scanDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// SnapshotMetrics returns live counts across endpoints, events, and delivery states.
func (s *Store) SnapshotMetrics() (MetricsSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	snap := MetricsSnapshot{
		ByStatus: map[string]int{
			string(StatusPending):        0,
			string(StatusInFlight):       0,
			string(StatusDelivered):      0,
			string(StatusRetryScheduled): 0,
			string(StatusDeadLetter):     0,
		},
	}
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM endpoints`).Scan(&snap.TotalEndpoints)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM events`).Scan(&snap.TotalEvents)

	rows, err := s.db.Query(`SELECT status, COUNT(*) FROM deliveries GROUP BY status`)
	if err != nil {
		return snap, err
	}
	defer rows.Close()
	for rows.Next() {
		var st string
		var cnt int
		if err := rows.Scan(&st, &cnt); err == nil {
			snap.ByStatus[st] = cnt
		}
	}
	return snap, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

// deliveryColumns are the columns scanDelivery reads. The secret is left out on purpose.
const deliveryColumns = `id, event_id, endpoint_id, tenant_id, endpoint_url, event_type, payload, trace_id,
	status, attempt_count, max_attempts, last_status_code, last_error, last_latency_ms, next_attempt_at, updated_at, created_at`

// scanDelivery reads deliveryColumns, followed by any extra columns.
func scanDelivery(rs rowScanner, extra ...any) (Delivery, error) {
	var d Delivery
	var statusStr, nextStr, updStr, crtStr string
	err := rs.Scan(append([]any{
		&d.ID, &d.EventID, &d.EndpointID, &d.TenantID, &d.EndpointURL,
		&d.EventType, &d.Payload, &d.TraceID, &statusStr, &d.AttemptCount, &d.MaxAttempts,
		&d.LastStatusCode, &d.LastError, &d.LastLatencyMs, &nextStr, &updStr, &crtStr,
	}, extra...)...)
	if err != nil {
		return Delivery{}, err
	}
	d.Status = DeliveryStatus(statusStr)
	d.NextAttemptAt, _ = time.Parse(time.RFC3339Nano, nextStr)
	d.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updStr)
	d.CreatedAt, _ = time.Parse(time.RFC3339Nano, crtStr)
	return d, nil
}

func matchesEventType(subscribed []string, eventType string) bool {
	for _, s := range subscribed {
		if s == "*" || s == eventType {
			return true
		}
	}
	return false
}

func newID(prefix string) string {
	return prefix + "_" + randomHex(8)
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
