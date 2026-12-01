// Package signing signs audit events with HMAC-SHA256 over the same canonical JSON
// as the Python kit's signing.py (json.dumps(sort_keys=True, separators=(",", ":"))),
// so either kit verifies the other's events.
package signing

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"

	"github.com/redactolabs/redacto_audit_log_kit/auditkit/internal/pyjson"
)

// SignatureKey is the structured metadata key the signature travels under; it is
// left out of what is signed.
const SignatureKey = "event_signature"

// Event is what gets signed. A nil body or label is signed as null.
type Event struct {
	Timestamp int64
	Body      *string
	Labels    map[string]*string
	Metadata  map[string]string
}

// Canonical returns the bytes the signature is computed over.
func Canonical(e Event) []byte {
	buf := []byte(`{"body":`)
	buf = appendNullable(buf, e.Body)
	buf = append(buf, `,"labels":{`...)
	for i, k := range sortedKeys(e.Labels, "") {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = pyjson.AppendString(buf, k, true)
		buf = append(buf, ':')
		buf = appendNullable(buf, e.Labels[k])
	}
	buf = append(buf, `},"structured_metadata":{`...)
	for i, k := range sortedKeys(e.Metadata, SignatureKey) {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = pyjson.AppendString(buf, k, true)
		buf = append(buf, ':')
		buf = pyjson.AppendString(buf, e.Metadata[k], true)
	}
	buf = append(buf, `},"timestamp":`...)
	buf = strconv.AppendInt(buf, e.Timestamp, 10)
	return append(buf, '}')
}

// Compute returns the hex HMAC-SHA256 of the event under key.
func Compute(e Event, key string) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write(Canonical(e))
	return hex.EncodeToString(mac.Sum(nil))
}

// Verify reports whether signature is the event's signature under key.
func Verify(e Event, key, signature string) bool {
	return hmac.Equal([]byte(Compute(e, key)), []byte(signature))
}

func appendNullable(buf []byte, s *string) []byte {
	if s == nil {
		return append(buf, "null"...)
	}
	return pyjson.AppendString(buf, *s, true)
}

func sortedKeys[V any](m map[string]V, skip string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		if k != skip {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}
