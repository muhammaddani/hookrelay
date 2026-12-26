package api_test

import (
	"net/http"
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
