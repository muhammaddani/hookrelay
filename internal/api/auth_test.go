package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/muhammaddani/hookrelay/internal/api"
	"github.com/muhammaddani/hookrelay/internal/dispatcher"
	"github.com/muhammaddani/hookrelay/internal/ratelimit"
	"github.com/muhammaddani/hookrelay/internal/store"
)

const adminToken = "test-admin-token"

func newServer(t *testing.T, token string) (*api.Server, *store.Store) {
	t.Helper()
	return newLimitedServer(t, token, 100)
}

func newLimitedServer(t *testing.T, token string, eventsPerMinute int) (*api.Server, *store.Store) {
	t.Helper()
	st, err := store.Open(":memory:", make([]byte, store.KeySize))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	// The dispatcher is not running, so deliveries keep the state each test gives them.
	disp := dispatcher.New(st, dispatcher.Config{AllowPrivate: true}, nil)
	return api.NewServer(st, disp, ratelimit.New(eventsPerMinute, time.Minute), true, token), st
}

func do(srv http.Handler, method, path, authorization, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if authorization != "" {
		r.Header.Set("Authorization", authorization)
	}
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	return w
}

func expect(t *testing.T, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Fatalf("status %d, want %d: %s", w.Code, want, w.Body)
	}
}

func tenantKey(t *testing.T, srv http.Handler, tenant string) (id, authorization string) {
	t.Helper()
	w := do(srv, http.MethodPost, "/api/v1/keys", "Bearer "+adminToken, `{"tenant_id":"`+tenant+`"}`)
	expect(t, w, http.StatusCreated)
	var k store.APIKey
	if err := json.Unmarshal(w.Body.Bytes(), &k); err != nil || k.Key == "" {
		t.Fatalf("decode key %s: %v", w.Body, err)
	}
	return k.ID, "Bearer " + k.Key
}

var protected = []struct {
	method, path string
	adminOnly    bool
}{
	{http.MethodGet, "/metrics", true},
	{http.MethodGet, "/api/v1/stats", true},
	{http.MethodGet, "/api/v1/keys", true},
	{http.MethodPost, "/api/v1/keys", true},
	{http.MethodDelete, "/api/v1/keys/key_1", true},
	{http.MethodGet, "/api/v1/endpoints", false},
	{http.MethodPost, "/api/v1/endpoints", false},
	{http.MethodPost, "/api/v1/events", false},
	{http.MethodGet, "/api/v1/deliveries", false},
	{http.MethodPost, "/api/v1/deliveries/dlv_1/replay", false},
}

func TestProtectedRoutesRejectBadCredentials(t *testing.T) {
	srv, _ := newServer(t, adminToken)
	for _, route := range protected {
		for _, auth := range []string{"", "Bearer", "Bearer ", "Bearer wrong", adminToken, "Basic " + adminToken, "Bearer " + adminToken + "x"} {
			w := do(srv, route.method, route.path, auth, `{}`)
			if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") == "" {
				t.Errorf("%s %s with %q: status %d", route.method, route.path, auth, w.Code)
			}
		}
	}
}

func TestTenantKeyCannotReachAdminRoutes(t *testing.T) {
	srv, _ := newServer(t, adminToken)
	_, acme := tenantKey(t, srv, "acme")
	for _, route := range protected {
		w := do(srv, route.method, route.path, acme, `{}`)
		if forbidden := w.Code == http.StatusForbidden; forbidden != route.adminOnly || w.Code == http.StatusUnauthorized {
			t.Errorf("%s %s with tenant key: status %d", route.method, route.path, w.Code)
		}
	}
}

func TestPublicRoutes(t *testing.T) {
	srv, _ := newServer(t, adminToken)
	expect(t, do(srv, http.MethodGet, "/health", "", ""), http.StatusOK)
	expect(t, do(srv, http.MethodGet, "/", "", ""), http.StatusOK)
}

func TestEmptyAdminTokenGrantsNothing(t *testing.T) {
	srv, _ := newServer(t, "")
	for _, auth := range []string{"", "Bearer", "Bearer "} {
		expect(t, do(srv, http.MethodGet, "/api/v1/stats", auth, ""), http.StatusUnauthorized)
	}
}

func TestEndpointSecretIsShownOnlyOnCreate(t *testing.T) {
	srv, _ := newServer(t, adminToken)
	_, acme := tenantKey(t, srv, "acme")
	w := do(srv, http.MethodPost, "/api/v1/endpoints", acme, `{"url":"https://hooks.example.com","secret":"whsec_private"}`)
	expect(t, w, http.StatusCreated)
	if !strings.Contains(w.Body.String(), `"secret":"whsec_private"`) || !strings.Contains(w.Body.String(), `"tenant_id":"acme"`) {
		t.Fatalf("create response: %s", w.Body)
	}
	for _, auth := range []string{acme, "Bearer " + adminToken} {
		w := do(srv, http.MethodGet, "/api/v1/endpoints", auth, "")
		expect(t, w, http.StatusOK)
		if body := w.Body.String(); strings.Contains(body, "secret") || !strings.Contains(body, "hooks.example.com") {
			t.Fatalf("list response: %s", body)
		}
	}
}

func TestTenantsAreIsolated(t *testing.T) {
	srv, st := newServer(t, adminToken)
	_, acme := tenantKey(t, srv, "acme")
	_, globex := tenantKey(t, srv, "globex")
	for _, auth := range []string{acme, globex} {
		expect(t, do(srv, http.MethodPost, "/api/v1/endpoints", auth, `{"url":"https://hooks.example.com","event_types":["a.b"]}`), http.StatusCreated)
		expect(t, do(srv, http.MethodPost, "/api/v1/events", auth, `{"event_type":"a.b"}`), http.StatusCreated)
	}

	// Naming another tenant is refused.
	for _, req := range [][3]string{
		{http.MethodPost, "/api/v1/endpoints", `{"tenant_id":"globex","url":"https://evil.example.com"}`},
		{http.MethodPost, "/api/v1/events", `{"tenant_id":"globex","event_type":"a.b"}`},
		{http.MethodGet, "/api/v1/endpoints?tenant_id=globex", ""},
		{http.MethodGet, "/api/v1/deliveries?tenant_id=globex", ""},
	} {
		if w := do(srv, req[0], req[1], acme, req[2]); w.Code != http.StatusForbidden {
			t.Errorf("%s %s: status %d", req[0], req[1], w.Code)
		}
	}

	// Lists contain only the caller's rows; the operator sees everything.
	for _, path := range []string{"/api/v1/endpoints", "/api/v1/deliveries", "/api/v1/deliveries?status=PENDING"} {
		if body := do(srv, http.MethodGet, path, acme, "").Body.String(); strings.Contains(body, "globex") || !strings.Contains(body, "acme") {
			t.Errorf("%s as acme: %s", path, body)
		}
		if body := do(srv, http.MethodGet, path, "Bearer "+adminToken, "").Body.String(); !strings.Contains(body, "globex") || !strings.Contains(body, "acme") {
			t.Errorf("%s as admin: %s", path, body)
		}
	}

	// Only the owner may replay a dead letter.
	claimed, err := st.ClaimDueDeliveries(time.Now().Add(time.Second), 10, time.Minute)
	if err != nil || len(claimed) != 2 {
		t.Fatalf("claim: %d, %v", len(claimed), err)
	}
	for _, d := range claimed {
		if _, err := st.MarkAttemptOutcome(d, store.StatusDeadLetter, 1, 500, "x", 1, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	dead, err := st.ListDeliveries("globex", "DEAD_LETTER", 10)
	if err != nil || len(dead) != 1 {
		t.Fatalf("globex dead letters: %d, %v", len(dead), err)
	}
	replay := "/api/v1/deliveries/" + dead[0].ID + "/replay"
	expect(t, do(srv, http.MethodPost, replay, acme, ""), http.StatusNotFound)
	expect(t, do(srv, http.MethodPost, replay, globex, ""), http.StatusAccepted)
}

func TestRevokedKeyStopsWorking(t *testing.T) {
	srv, _ := newServer(t, adminToken)
	id, acme := tenantKey(t, srv, "acme")
	expect(t, do(srv, http.MethodGet, "/api/v1/deliveries", acme, ""), http.StatusOK)
	expect(t, do(srv, http.MethodDelete, "/api/v1/keys/"+id, "Bearer "+adminToken, ""), http.StatusNoContent)
	expect(t, do(srv, http.MethodGet, "/api/v1/deliveries", acme, ""), http.StatusUnauthorized)
	expect(t, do(srv, http.MethodDelete, "/api/v1/keys/"+id, "Bearer "+adminToken, ""), http.StatusNotFound)
}

func TestKeyRequiresTenant(t *testing.T) {
	srv, _ := newServer(t, adminToken)
	expect(t, do(srv, http.MethodPost, "/api/v1/keys", "Bearer "+adminToken, `{"tenant_id":" "}`), http.StatusBadRequest)
}
