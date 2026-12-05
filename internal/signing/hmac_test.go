package signing

import (
	"strconv"
	"testing"
	"time"
)

func TestHMACSignAndVerifyWithReplayWindow(t *testing.T) {
	now := time.Date(2026, 12, 6, 1, 0, 0, 0, time.UTC)
	payload := []byte(`{"order_id":"ord_99","amount":150000}`)
	secret := "whsec_test_secret_key"
	ts := now.Unix()

	sig := Sign(secret, ts, payload)
	if err := Verify(secret, sig, strconv.FormatInt(ts, 10), payload, now.Add(30*time.Second), 5*time.Minute); err != nil {
		t.Fatalf("expected valid signature, got %v", err)
	}

	// Tampered payload must fail
	if err := Verify(secret, sig, strconv.FormatInt(ts, 10), []byte(`{"order_id":"ord_99","amount":1}`), now, 5*time.Minute); err == nil {
		t.Fatal("expected tampered payload to fail signature verification")
	}

	// Stale timestamp outside replay window must fail
	if err := Verify(secret, sig, strconv.FormatInt(ts, 10), payload, now.Add(10*time.Minute), 5*time.Minute); err == nil {
		t.Fatal("expected replayed timestamp outside 5m window to fail")
	}
}
