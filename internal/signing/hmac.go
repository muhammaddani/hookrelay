// Package signing implements HMAC-SHA256 webhook signatures with replay-window verification.
package signing

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	HeaderSignature = "X-HookRelay-Signature"
	HeaderTimestamp = "X-HookRelay-Timestamp"
	HeaderDelivery  = "X-HookRelay-Delivery-ID"
	HeaderEventType = "X-HookRelay-Event"
	HeaderTrace     = "traceparent"
)

// Sign computes "v1=<hex(HMAC-SHA256(secret, timestamp.body))>".
func Sign(secret string, timestamp int64, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	mac.Write([]byte("."))
	mac.Write(payload)
	return "v1=" + hex.EncodeToString(mac.Sum(nil))
}

// Verify validates a webhook signature in constant time and enforces a replay-window tolerance.
func Verify(secret, signatureHeader, timestampHeader string, payload []byte, now time.Time, tolerance time.Duration) error {
	if secret == "" {
		return errors.New("webhook secret is empty")
	}
	ts, err := strconv.ParseInt(strings.TrimSpace(timestampHeader), 10, 64)
	if err != nil {
		return fmt.Errorf("invalid timestamp header: %w", err)
	}
	if tolerance > 0 {
		diff := now.UTC().Sub(time.Unix(ts, 0).UTC())
		if diff < 0 {
			diff = -diff
		}
		if diff > tolerance {
			return fmt.Errorf("webhook timestamp outside replay tolerance (%s)", tolerance)
		}
	}

	expected := Sign(secret, ts, payload)
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(signatureHeader)), []byte(expected)) != 1 {
		return errors.New("invalid webhook HMAC signature")
	}
	return nil
}
