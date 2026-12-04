package auditkit_test

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/redactolabs/redacto_audit_log_kit/auditkit"
)

func TestBuildAttributes_ReadsThroughPointersAndSkipsNil(t *testing.T) {
	t.Parallel()
	reason := "manual"
	var missing *string

	got := auditkit.BuildAttributes(map[string]any{
		"reason":  &reason,
		"missing": missing,
		"wait":    5 * time.Second,
		"nested":  map[string]any{"r": &reason, "none": missing, "waits": []time.Duration{5 * time.Second}},
	})

	want := map[string]string{
		"reason": "manual",
		"wait":   "5s",
		"nested": `{"none":null,"r":"manual","waits":["5s"]}`,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("\n got %v\nwant %v", got, want)
	}
}

func TestValidate_SecondsOverflowingNanosecondsRejected(t *testing.T) {
	t.Parallel()
	event := anEvent()
	event.CreatedNS = 10_000_000_000

	if err := event.Validate(); !errors.Is(err, auditkit.ErrInvalidData) {
		t.Errorf("created: want ErrInvalidData, got %v", err)
	}
	for _, q := range []auditkit.Query{{Start: 10_000_000_000}, {End: 10_000_000_000}} {
		if err := q.Validate(); !errors.Is(err, auditkit.ErrInvalidData) {
			t.Errorf("%+v: want ErrInvalidData, got %v", q, err)
		}
	}
}
