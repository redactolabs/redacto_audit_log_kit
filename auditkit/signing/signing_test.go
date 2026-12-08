package signing_test

import (
	"encoding/json"
	"testing"

	"github.com/redactolabs/redacto_audit_log_kit/auditkit/internal/golden"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/signing"
)

type goldenEvent struct {
	Timestamp          json.Number        `json:"timestamp"`
	Body               *string            `json:"body"`
	Labels             map[string]*string `json:"labels"`
	StructuredMetadata map[string]string  `json:"structured_metadata"`
}

func TestCompute_MatchesPythonGolden(t *testing.T) {
	t.Parallel()
	for _, c := range golden.Load(t, "signing") {
		t.Run(c.Name(), func(t *testing.T) {
			t.Parallel()
			var key string
			var in goldenEvent
			var want struct{ Canonical, Signature string }
			c.Decode(t, "key", &key)
			c.Decode(t, "event", &in)
			c.Decode(t, "want", &want)
			ts, err := in.Timestamp.Int64()
			if err != nil {
				t.Fatal(err)
			}
			event := signing.Event{Timestamp: ts, Body: in.Body, Labels: in.Labels, Metadata: in.StructuredMetadata}

			if got := string(signing.Canonical(event)); got != want.Canonical {
				t.Errorf("canonical\n got %s\nwant %s", got, want.Canonical)
			}
			if got := signing.Compute(event, key); got != want.Signature {
				t.Errorf("signature got %s want %s", got, want.Signature)
			}
			if !signing.Verify(event, key, want.Signature) {
				t.Error("the Python signature does not verify")
			}
		})
	}
}

func TestVerify_RejectsTamperingAndOtherKeys(t *testing.T) {
	t.Parallel()
	body := "consent granted"
	event := signing.Event{Timestamp: 1, Body: &body, Labels: map[string]*string{}, Metadata: map[string]string{"action": "a"}}
	signature := signing.Compute(event, "key-a")

	tampered := event
	other := "consent withdrawn"
	tampered.Body = &other
	if signing.Verify(tampered, "key-a", signature) {
		t.Error("a changed body verified")
	}
	if signing.Verify(event, "key-b", signature) {
		t.Error("another key verified")
	}
}
