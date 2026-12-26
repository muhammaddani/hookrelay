package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// APIKey authorizes requests on behalf of a single tenant.
type APIKey struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	Key       string    `json:"key,omitempty"` // returned only by CreateAPIKey; the database keeps a hash
	CreatedAt time.Time `json:"created_at"`
}

// CreateAPIKey issues a new key for tenantID.
func (s *Store) CreateAPIKey(tenantID string) (APIKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	k := APIKey{
		ID:        newID("key"),
		TenantID:  tenantID,
		Key:       "hrk_" + randomHex(32),
		CreatedAt: time.Now().UTC(),
	}
	_, err := s.db.Exec(
		`INSERT INTO api_keys (id, tenant_id, key_hash, created_at) VALUES (?, ?, ?, ?)`,
		k.ID, k.TenantID, hashKey(k.Key), k.CreatedAt.Format(time.RFC3339Nano),
	)
	if err != nil {
		return APIKey{}, fmt.Errorf("insert api key: %w", err)
	}
	return k, nil
}

// ListAPIKeys returns all active keys without their values.
func (s *Store) ListAPIKeys() ([]APIKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rows, err := s.db.Query(`SELECT id, tenant_id, created_at FROM api_keys ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []APIKey
	for rows.Next() {
		var k APIKey
		var createdRaw string
		if err := rows.Scan(&k.ID, &k.TenantID, &createdRaw); err != nil {
			return nil, err
		}
		k.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdRaw)
		out = append(out, k)
	}
	return out, rows.Err()
}

// RevokeAPIKey deletes a key, which stops working immediately.
func (s *Store) RevokeAPIKey(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	res, err := s.db.Exec(`DELETE FROM api_keys WHERE id = ?`, id)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return err
}

// TenantForAPIKey returns the tenant a key belongs to, or ErrNotFound.
func (s *Store) TenantForAPIKey(key string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var tenantID string
	err := s.db.QueryRow(`SELECT tenant_id FROM api_keys WHERE key_hash = ?`, hashKey(key)).Scan(&tenantID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return tenantID, err
}

// hashKey needs no salt or slow hash: keys are 256-bit random values, not passwords.
func hashKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}
