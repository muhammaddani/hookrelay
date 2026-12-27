package store_test

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/muhammaddani/hookrelay/internal/store"
)

const plainSecret = "whsec_plain_text_marker"

// edit changes the database file while HookRelay is stopped.
func edit(t *testing.T, path string, statements ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, s := range statements {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

func query(t *testing.T, path, q string) (out string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.QueryRow(q).Scan(&out); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return out
}

func fileContains(t *testing.T, path, text string) bool {
	t.Helper()
	files, err := filepath.Glob(path + "*") // with the journal or WAL, if any
	if err != nil || len(files) == 0 {
		t.Fatalf("no database files: %v", err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte(text)) {
			return true
		}
	}
	return false
}

func register(t *testing.T, st *store.Store, tenant, secret string) store.Endpoint {
	t.Helper()
	ep, err := st.CreateEndpoint(store.Endpoint{TenantID: tenant, URL: "https://hooks.example.com", Secret: secret})
	if err != nil {
		t.Fatal(err)
	}
	return ep
}

func ingest(t *testing.T, st *store.Store, tenant string) {
	t.Helper()
	if _, _, _, err := st.IngestEvent(store.Event{TenantID: tenant, EventType: "a.b", Payload: "{}"}); err != nil {
		t.Fatal(err)
	}
}

func TestSecretsAreEncryptedAtRest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.db")
	st := open(t, path)
	if ep := register(t, st, "acme", plainSecret); ep.Secret != plainSecret {
		t.Fatalf("creation returned %q", ep.Secret)
	}
	generated := register(t, st, "acme", "").Secret
	ingest(t, st, "acme")
	list, err := st.ListDeliveries("", "", 10)
	if err != nil || len(list) != 2 || list[0].EndpointSecret != "" {
		t.Fatalf("a listing must not carry secrets: %+v, %v", list, err)
	}
	_ = st.Close()

	for _, secret := range []string{plainSecret, generated} {
		if fileContains(t, path, secret) {
			t.Errorf("%s is in the database file", secret)
		}
	}

	got := map[string]bool{}
	for _, d := range claim(t, open(t, path), time.Now().Add(time.Second), 2) {
		got[d.EndpointSecret] = d.SecretErr == nil
	}
	if !got[plainSecret] || !got[generated] {
		t.Errorf("claimed with %v", got)
	}
}

// v020 creates a database as v0.2.0 left it: plain-text secrets, also in deleted rows, and no settings.
func v020(t *testing.T, path string, deliveries int) {
	t.Helper()
	st := open(t, path)
	register(t, st, "acme", "x")
	_ = st.Close()
	edit(t, path,
		`UPDATE endpoints SET id = 'ep_1', secret = '`+plainSecret+`'`,
		`DROP TABLE settings`,
		`DROP INDEX idx_deliveries_plain`,
		fmt.Sprintf(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < %d)
		 INSERT INTO deliveries SELECT 'dlv_' || i, 'evt_1', 'ep_1', 'acme', 'https://hooks.example.com', '%s', 'a.b', '{}', 't',
		 'PENDING', 0, 5, 0, '', 0, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z' FROM n`, deliveries+50, plainSecret),
		fmt.Sprintf(`DELETE FROM deliveries WHERE CAST(substr(id, 5) AS INTEGER) > %d`, deliveries),
	)
	if !fileContains(t, path, plainSecret) {
		t.Fatal("the fixture has no plain-text secret")
	}
}

func TestPlainTextSecretsAreEncryptedOnUpgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v020.db")
	const deliveries = 1203 // more than two batches
	v020(t, path, deliveries)

	st := open(t, path)
	for range 2 {
		for _, d := range claim(t, st, time.Now(), 10) {
			if d.EndpointSecret != plainSecret || d.SecretErr != nil {
				t.Fatalf("claimed with %q, %v", d.EndpointSecret, d.SecretErr)
			}
		}
	}
	_ = st.Close()
	if fileContains(t, path, plainSecret) {
		t.Error("the plain-text secret is still in the database file")
	}
	if n := query(t, path, `SELECT COUNT(*) FROM deliveries WHERE endpoint_secret LIKE 'enc:v1:%'`); n != fmt.Sprint(deliveries) {
		t.Errorf("%s of %d deliveries are encrypted", n, deliveries)
	}

	before := query(t, path, `SELECT secret FROM endpoints`)
	_ = open(t, path).Close()
	if query(t, path, `SELECT secret FROM endpoints`) != before {
		t.Error("an encrypted secret was encrypted again")
	}
}

// A start that was interrupted after encrypting must still remove the old values from the file.
func TestInterruptedUpgradeIsFinished(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.db")
	_ = open(t, path).Close()
	edit(t, path,
		`CREATE TABLE leftover AS SELECT '`+plainSecret+`' AS s`,
		`DROP TABLE leftover`,
		`INSERT INTO settings VALUES ('plaintext_scrub_pending', '1')`)
	if !fileContains(t, path, plainSecret) {
		t.Fatal("the fixture has no leftover")
	}
	_ = open(t, path).Close()
	if fileContains(t, path, plainSecret) {
		t.Error("the leftover is still in the file")
	}
	if query(t, path, `SELECT COUNT(*) FROM settings WHERE name = 'plaintext_scrub_pending'`) != "0" {
		t.Error("the file would be rewritten at every start")
	}
}

// The documented way to rotate a secret is to edit the row while HookRelay is stopped.
func TestManuallyChangedSecretIsUsedAndEncrypted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.db")
	st := open(t, path)
	register(t, st, "acme", "old")
	_ = st.Close()
	edit(t, path, `UPDATE endpoints SET secret = '`+plainSecret+`'`)

	st = open(t, path)
	ingest(t, st, "acme")
	if d := claim(t, st, time.Now().Add(time.Second), 1)[0]; d.EndpointSecret != plainSecret {
		t.Errorf("signed with %q", d.EndpointSecret)
	}
	_ = st.Close()
	if fileContains(t, path, plainSecret) {
		t.Error("the new secret is in the file in plain text")
	}
}

func TestWrongKeyIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.db")
	_ = open(t, path).Close() // even an empty database belongs to one key
	edit(t, path, `INSERT INTO endpoints VALUES ('ep_1', 'acme', 'https://hooks.example.com', '`+plainSecret+`', '["*"]', 5, 1, '')`)

	if _, err := store.Open(path, bytes.Repeat([]byte{8}, store.KeySize)); !errors.Is(err, store.ErrWrongKey) {
		t.Fatalf("got %v, want ErrWrongKey", err)
	}
	if query(t, path, `SELECT secret FROM endpoints`) != plainSecret {
		t.Error("a refused start changed the database")
	}
	for _, n := range []int{0, 16, 31, 33} {
		if _, err := store.Open(":memory:", make([]byte, n)); err == nil {
			t.Errorf("accepted a key of %d bytes", n)
		}
	}
	_ = open(t, path).Close()
}

func TestStoredSecretsCannotBeMovedOrChanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.db")
	st := open(t, path)
	mine := register(t, st, "acme", "mine")
	theirs := register(t, st, "globex", "theirs")
	third := register(t, st, "initech", "third")
	good := register(t, st, "umbrella", "good")
	_ = st.Close()
	edit(t, path,
		`UPDATE endpoints SET secret = (SELECT secret FROM endpoints WHERE id = '`+theirs.ID+`') WHERE id = '`+mine.ID+`'`,
		`UPDATE endpoints SET secret = substr(secret, 1, length(secret) - 4) || 'AAAA' WHERE id = '`+theirs.ID+`'`,
		`UPDATE endpoints SET secret = 'enc:v1:' WHERE id = '`+third.ID+`'`)

	st = open(t, path)
	for _, tenant := range []string{"acme", "globex", "initech", "umbrella"} {
		ingest(t, st, tenant)
	}
	// The damaged rows are reported one by one, and the healthy one is still delivered.
	for _, d := range claim(t, st, time.Now().Add(time.Second), 4) {
		if healthy := d.EndpointID == good.ID; healthy != (d.SecretErr == nil) || (!healthy && d.EndpointSecret != "") {
			t.Errorf("%s: secret %q, error %v", d.TenantID, d.EndpointSecret, d.SecretErr)
		}
	}
}

// AES-GCM breaks when a nonce is used twice. The nonce is the first 16 characters after the prefix.
func TestEverySecretHasItsOwnNonce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.db")
	st := open(t, path)
	for range 20 {
		register(t, st, "acme", plainSecret)
	}
	_ = st.Close()
	if n := query(t, path, `SELECT COUNT(DISTINCT substr(secret, 8, 16)) FROM endpoints`); n != "20" {
		t.Errorf("20 secrets use %s nonces", n)
	}
}

func TestSecretMayLookEncrypted(t *testing.T) {
	st := open(t, ":memory:")
	secret := "enc:v1:" + strings.Repeat("A", 60)
	register(t, st, "acme", secret)
	ingest(t, st, "acme")
	if d := claim(t, st, time.Now().Add(time.Second), 1)[0]; d.EndpointSecret != secret {
		t.Errorf("signed with %q, %v", d.EndpointSecret, d.SecretErr)
	}
}
