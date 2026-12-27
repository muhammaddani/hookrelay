package api_test

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
)

const maxBody = 1 << 20

// eventOfSize returns a valid event request body of exactly n bytes.
func eventOfSize(n int) string {
	const prefix, suffix = `{"tenant_id":"acme","event_type":"a.b","payload":"`, `"}`
	return prefix + strings.Repeat("x", n-len(prefix)-len(suffix)) + suffix
}

func TestBodySizeLimit(t *testing.T) {
	srv, st := newServer(t, adminToken)
	admin := "Bearer " + adminToken

	expect(t, do(srv, http.MethodPost, "/api/v1/events", admin, eventOfSize(maxBody)), http.StatusCreated)
	for _, path := range []string{"/api/v1/events", "/api/v1/endpoints", "/api/v1/keys"} {
		if w := do(srv, http.MethodPost, path, admin, eventOfSize(maxBody+1)); w.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("%s: status %d, want 413", path, w.Code)
		}
	}
	if snap, err := st.SnapshotMetrics(); err != nil || snap.TotalEvents != 1 {
		t.Errorf("stored %d events, want 1 (%v)", snap.TotalEvents, err)
	}

	// Malformed bodies within the limit are still a plain bad request.
	expect(t, do(srv, http.MethodPost, "/api/v1/events", admin, `{"tenant_id":`), http.StatusBadRequest)
}

func TestEventRateLimit(t *testing.T) {
	srv, st := newLimitedServer(t, adminToken, 2)
	admin := "Bearer " + adminToken
	_, acme := tenantKey(t, srv, "acme")
	_, globex := tenantKey(t, srv, "globex")
	const event = `{"event_type":"a.b"}`

	// Requests that never become events must not use up the quota.
	expect(t, do(srv, http.MethodPost, "/api/v1/events", acme, `{"event_type":" "}`), http.StatusBadRequest)
	expect(t, do(srv, http.MethodPost, "/api/v1/events", globex, `{"tenant_id":"acme","event_type":"a.b"}`), http.StatusForbidden)

	for i, want := range []string{"1", "0"} {
		w := do(srv, http.MethodPost, "/api/v1/events", acme, event)
		expect(t, w, http.StatusCreated)
		if got := w.Header().Get("X-RateLimit-Remaining"); got != want {
			t.Errorf("event %d: remaining %q, want %q", i+1, got, want)
		}
	}

	// The quota belongs to the tenant, whichever credential sends the event.
	for name, w := range map[string]string{"tenant key": acme, "admin token": admin} {
		body := event
		if w == admin {
			body = `{"tenant_id":"acme","event_type":"a.b"}`
		}
		resp := do(srv, http.MethodPost, "/api/v1/events", w, body)
		if resp.Code != http.StatusTooManyRequests || resp.Header().Get("X-RateLimit-Remaining") != "0" {
			t.Errorf("%s: status %d, headers %v", name, resp.Code, resp.Header())
		}
		if wait, err := strconv.Atoi(resp.Header().Get("Retry-After")); err != nil || wait < 1 || wait > 60 {
			t.Errorf("%s: Retry-After %q", name, resp.Header().Get("Retry-After"))
		}
	}
	if snap, err := st.SnapshotMetrics(); err != nil || snap.TotalEvents != 2 {
		t.Errorf("stored %d events, want 2 (%v)", snap.TotalEvents, err)
	}

	expect(t, do(srv, http.MethodPost, "/api/v1/events", globex, event), http.StatusCreated)
	expect(t, do(srv, http.MethodGet, "/api/v1/deliveries", acme, ""), http.StatusOK)
}
