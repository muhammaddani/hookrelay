package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"

	"github.com/muhammaddani/hookrelay/internal/store"
)

// principal is the authenticated caller: the operator, or a single tenant.
type principal struct {
	admin    bool
	tenantID string // set unless admin
}

// scope resolves the tenant a request may act on. The operator may name any tenant, or none for
// all of them. A tenant key always acts on its own tenant and may not name another.
func (p principal) scope(requested string) (tenantID string, ok bool) {
	if p.admin {
		return requested, true
	}
	return p.tenantID, requested == "" || requested == p.tenantID
}

type authedHandler func(http.ResponseWriter, *http.Request, principal)

// authed requires the admin token or a tenant API key.
func (s *Server) authed(next authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := s.authenticate(r)
		if errors.Is(err, store.ErrNotFound) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="hookrelay"`)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing or invalid bearer token"})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "authentication unavailable"})
			return
		}
		next(w, r, p)
	}
}

// adminOnly requires the admin token.
func (s *Server) adminOnly(next http.HandlerFunc) http.HandlerFunc {
	return s.authed(func(w http.ResponseWriter, r *http.Request, p principal) {
		if !p.admin {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "admin token required"})
			return
		}
		next(w, r)
	})
}

func (s *Server) authenticate(r *http.Request) (principal, error) {
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	token = strings.TrimSpace(token)
	if !strings.EqualFold(scheme, "Bearer") || token == "" {
		return principal{}, store.ErrNotFound
	}
	// Hashing first makes the comparison independent of the token's length.
	got, want := sha256.Sum256([]byte(token)), sha256.Sum256([]byte(s.adminToken))
	if s.adminToken != "" && subtle.ConstantTimeCompare(got[:], want[:]) == 1 {
		return principal{admin: true}, nil
	}
	tenantID, err := s.store.TenantForAPIKey(token)
	return principal{tenantID: tenantID}, err
}

func writeWrongTenant(w http.ResponseWriter) {
	writeJSON(w, http.StatusForbidden, map[string]string{"error": "API key does not belong to this tenant"})
}

func (s *Server) handleKeys(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		keys, err := s.store.ListAPIKeys()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"keys": keys})

	case http.MethodPost:
		var body struct {
			TenantID string `json:"tenant_id"`
		}
		if !decodeBody(w, r, &body) {
			return
		}
		if strings.TrimSpace(body.TenantID) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "tenant_id is required"})
			return
		}
		key, err := s.store.CreateAPIKey(body.TenantID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, key)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleKeyRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	err := s.store.RevokeAPIKey(strings.TrimPrefix(r.URL.Path, "/api/v1/keys/"))
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "API key not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
