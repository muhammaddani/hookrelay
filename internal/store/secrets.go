package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const (
	// KeySize is the length in bytes of the key that encrypts endpoint secrets (AES-256).
	KeySize = 32

	sealedPrefix = "enc:v1:"

	// Rows written by v0.2.0 or edited by hand hold the secret in plain text. The expression must
	// match the one of idx_deliveries_plain, which keeps this check fast on a large table.
	plainEndpoints  = `substr(secret, 1, 7) <> 'enc:v1:'`
	plainDeliveries = `substr(endpoint_secret, 1, 7) <> 'enc:v1:'`

	keyCheckSetting = "encryption_key_check"
	scrubSetting    = "plaintext_scrub_pending"
)

var (
	// ErrWrongKey is returned by Open when the database was encrypted with a different key.
	ErrWrongKey = errors.New("the encryption key does not match this database")

	errUnreadableSecret = errors.New("signing secret cannot be decrypted")
)

// sealer encrypts endpoint secrets. Each one is bound to its endpoint ID, so a stored value
// cannot be moved to another endpoint.
type sealer struct{ aead cipher.AEAD }

func newSealer(key []byte) (sealer, error) {
	if len(key) != KeySize {
		return sealer{}, fmt.Errorf("encryption key must be %d bytes", KeySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return sealer{}, err
	}
	aead, err := cipher.NewGCM(block)
	return sealer{aead}, err
}

func (s sealer) seal(secret, endpointID string) (string, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := s.aead.Seal(nonce, nonce, []byte(secret), []byte(endpointID))
	return sealedPrefix + base64.RawStdEncoding.EncodeToString(sealed), nil
}

func (s sealer) open(stored, endpointID string) (string, error) {
	encoded, ok := strings.CutPrefix(stored, sealedPrefix)
	if !ok {
		return "", errUnreadableSecret
	}
	sealed, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil || len(sealed) < s.aead.NonceSize() {
		return "", errUnreadableSecret
	}
	n := s.aead.NonceSize()
	secret, err := s.aead.Open(nil, sealed[:n], sealed[n:], []byte(endpointID))
	if err != nil {
		return "", errUnreadableSecret
	}
	return string(secret), nil
}

// protectSecrets verifies the key and encrypts any secret that is still in plain text.
func (s *Store) protectSecrets() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := s.checkKey(tx); err != nil {
		return err
	}
	endpoints, err := s.sealRows(tx,
		`SELECT id, id, secret FROM endpoints WHERE `+plainEndpoints+` LIMIT 500`,
		`UPDATE endpoints SET secret = ? WHERE id = ?`)
	if err != nil {
		return fmt.Errorf("encrypt endpoint secrets: %w", err)
	}
	deliveries, err := s.sealRows(tx,
		`SELECT id, endpoint_id, endpoint_secret FROM deliveries WHERE `+plainDeliveries+` LIMIT 500`,
		`UPDATE deliveries SET endpoint_secret = ? WHERE id = ?`)
	if err != nil {
		return fmt.Errorf("encrypt delivery secrets: %w", err)
	}
	if endpoints+deliveries > 0 {
		if _, err := tx.Exec(`INSERT OR REPLACE INTO settings (name, value) VALUES (?, '1')`, scrubSetting); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return s.scrubPlaintext()
}

func (s *Store) checkKey(tx *sql.Tx) error {
	var stored string
	err := tx.QueryRow(`SELECT value FROM settings WHERE name = ?`, keyCheckSetting).Scan(&stored)
	switch {
	case err == nil:
		if _, err := s.secrets.open(stored, keyCheckSetting); err != nil {
			return ErrWrongKey
		}
		return nil
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	check, err := s.secrets.seal("hookrelay", keyCheckSetting)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO settings (name, value) VALUES (?, ?)`, keyCheckSetting, check)
	return err
}

// sealRows encrypts the rows that query returns (row ID, endpoint ID, secret) until none are left.
func (s *Store) sealRows(tx *sql.Tx, query, update string) (int, error) {
	type row struct{ id, endpointID, secret string }
	total := 0
	for {
		rows, err := tx.Query(query)
		if err != nil {
			return total, err
		}
		var batch []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.id, &r.endpointID, &r.secret); err != nil {
				_ = rows.Close()
				return total, err
			}
			batch = append(batch, r)
		}
		_ = rows.Close()
		if err := rows.Err(); err != nil || len(batch) == 0 {
			return total, err
		}
		for _, r := range batch {
			sealed, err := s.secrets.seal(r.secret, r.endpointID)
			if err != nil {
				return total, err
			}
			if _, err := tx.Exec(update, sealed, r.id); err != nil {
				return total, err
			}
		}
		total += len(batch)
	}
}

// scrubPlaintext rewrites the database file, because SQLite leaves old values in unused space.
// It stays pending until it succeeds, so an interrupted start does not skip it.
func (s *Store) scrubPlaintext() error {
	var pending int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM settings WHERE name = ?`, scrubSetting).Scan(&pending); err != nil || pending == 0 {
		return err
	}
	if _, err := s.db.Exec(`VACUUM; PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return fmt.Errorf("remove plain-text secrets from the database file (needs free disk space up to twice its size): %w", err)
	}
	_, err := s.db.Exec(`DELETE FROM settings WHERE name = ?`, scrubSetting)
	return err
}
