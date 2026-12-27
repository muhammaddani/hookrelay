package dispatcher_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/muhammaddani/hookrelay/internal/api"
	"github.com/muhammaddani/hookrelay/internal/dispatcher"
	"github.com/muhammaddani/hookrelay/internal/ratelimit"
	"github.com/muhammaddani/hookrelay/internal/signing"
	"github.com/muhammaddani/hookrelay/internal/store"
)

const adminToken = "test-admin-token"

// adminRequest builds a request authenticated as the operator.
func adminRequest(method, target string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, target, body)
	r.Header.Set("Authorization", "Bearer "+adminToken)
	return r
}

func TestEndToEndIdempotencyHMACRetriesDLQAndReplay(t *testing.T) {
	st, err := store.Open(":memory:", make([]byte, store.KeySize))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	// Receiver fails the first 2 attempts (triggering retry -> DLQ with max_attempts=2),
	// then succeeds after operator replays from DLQ and verifies HMAC signature + traceparent.
	var failMode atomic.Bool
	failMode.Store(true)
	var verifiedHits atomic.Int32

	const epSecret = "whsec_live_verification_key"
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sig := r.Header.Get(signing.HeaderSignature)
		ts := r.Header.Get(signing.HeaderTimestamp)
		tp := r.Header.Get(signing.HeaderTrace)
		if tp == "" {
			t.Errorf("missing W3C traceparent header")
		}
		if err := signing.Verify(epSecret, sig, ts, body, time.Now().UTC(), 5*time.Minute); err != nil {
			t.Errorf("receiver HMAC verification failed: %v", err)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if failMode.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		verifiedHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	disp := dispatcher.New(st, dispatcher.Config{
		Workers:      4,
		PollInterval: 20 * time.Millisecond,
		BaseBackoff:  25 * time.Millisecond,
		MaxBackoff:   50 * time.Millisecond,
		AllowPrivate: true,
	}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go disp.Run(ctx)

	srv := api.NewServer(st, disp, ratelimit.New(50, time.Minute), true, adminToken)

	// 1. Register endpoint with max_attempts = 2
	epReq := adminRequest(http.MethodPost, "/api/v1/endpoints", bytes.NewBufferString(
		`{"tenant_id":"acme","url":"`+receiver.URL+`","secret":"`+epSecret+`","event_types":["invoice.paid"],"max_attempts":2}`,
	))
	epRec := httptest.NewRecorder()
	srv.ServeHTTP(epRec, epReq)
	if epRec.Code != http.StatusCreated {
		t.Fatalf("create endpoint failed: %d %s", epRec.Code, epRec.Body.String())
	}

	// 2. Ingest event twice with the SAME Idempotency-Key -> deduplicated!
	evBody := `{"tenant_id":"acme","event_type":"invoice.paid","payload":{"invoice_id":"inv_100"}}`
	req1 := adminRequest(http.MethodPost, "/api/v1/events", bytes.NewBufferString(evBody))
	req1.Header.Set("Idempotency-Key", "idem-inv-100")
	rec1 := httptest.NewRecorder()
	srv.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusCreated {
		t.Fatalf("1st ingest failed: %d %s", rec1.Code, rec1.Body.String())
	}

	req2 := adminRequest(http.MethodPost, "/api/v1/events", bytes.NewBufferString(evBody))
	req2.Header.Set("Idempotency-Key", "idem-inv-100")
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("2nd idempotent ingest expected 200 OK, got %d", rec2.Code)
	}

	// 3. Wait for delivery to exhaust 2 attempts and land in DEAD_LETTER
	var dlqID string
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		list, _ := st.ListDeliveries("", string(store.StatusDeadLetter), 10)
		if len(list) == 1 {
			dlqID = list[0].ID
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if dlqID == "" {
		t.Fatal("timed out waiting for delivery to transition to DEAD_LETTER")
	}

	// 4. Heal receiver and replay from DLQ via REST API
	failMode.Store(false)
	replayReq := adminRequest(http.MethodPost, "/api/v1/deliveries/"+dlqID+"/replay", nil)
	replayRec := httptest.NewRecorder()
	srv.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusAccepted {
		t.Fatalf("DLQ replay failed: %d %s", replayRec.Code, replayRec.Body.String())
	}

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if verifiedHits.Load() == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if verifiedHits.Load() != 1 {
		t.Fatalf("expected exactly 1 verified delivery after DLQ replay, got %d", verifiedHits.Load())
	}

	// 5. Verify Prometheus /metrics endpoint reports DELIVERED=1
	mRec := httptest.NewRecorder()
	srv.ServeHTTP(mRec, adminRequest(http.MethodGet, "/metrics", nil))
	if mRec.Code != http.StatusOK || !bytes.Contains(mRec.Body.Bytes(), []byte(`hookrelay_deliveries_status{status="DELIVERED"} 1`)) {
		t.Fatalf("unexpected /metrics output:\n%s", mRec.Body.String())
	}
}

func TestSSRFBlocksPrivateDestinationsByDefault(t *testing.T) {
	blocked := []string{
		"http://127.0.0.1:8080/hook",
		"http://169.254.169.254/latest/meta-data",
		"http://10.0.0.5/internal",
		"http://localhost:3000/callback",
		"file:///etc/passwd",
	}
	for _, u := range blocked {
		if err := dispatcher.ValidateDestinationURL(u, false); err == nil {
			t.Errorf("expected SSRF guard to block %q", u)
		}
	}
	if err := dispatcher.ValidateDestinationURL("https://hooks.example.com/v1", false); err != nil {
		t.Errorf("expected public https URL allowed, got %v", err)
	}
}

func BenchmarkHMACSign(b *testing.B) {
	payload := []byte(`{"tenant":"acme","event":"payment.succeeded","amount":250000,"currency":"IDR"}`)
	for i := 0; i < b.N; i++ {
		_ = signing.Sign("whsec_benchmark_secret", 1765000000, payload)
	}
}

func BenchmarkIdempotentEventIngest(b *testing.B) {
	st, err := store.Open(":memory:", make([]byte, store.KeySize))
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	_, _ = st.CreateEndpoint(store.Endpoint{
		TenantID:   "acme",
		URL:        "https://hooks.example.com/ingest",
		EventTypes: []string{"order.created"},
	})
	payload, _ := json.Marshal(map[string]any{"order_id": "ord_123", "total": 99000})

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _, _ = st.IngestEvent(store.Event{
			TenantID:  "acme",
			EventType: "order.created",
			Payload:   string(payload),
		})
	}
}
