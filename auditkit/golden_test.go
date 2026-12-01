package auditkit_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/redactolabs/redacto_audit_log_kit/auditkit"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/internal/golden"
)

const goldenKey = "golden-signing-key"

// eventFromPython maps a Python AuditEvent kwargs dict onto Event.
func eventFromPython(t *testing.T, fields map[string]any) auditkit.Event {
	t.Helper()
	var e auditkit.Event
	str := func(name string) *string {
		if v, ok := fields[name]; ok && v != nil {
			s := v.(string)
			return &s
		}
		return nil
	}
	e.OrganizationUUID = str("organization_uuid")
	e.WorkspaceUUID = str("workspace_uuid")
	e.VRMVendorID = str("vrm_vendor_id")
	e.ServiceName = str("service_name")
	e.KBID = str("kb_id")
	e.Action = str("action")
	e.Crud = str("crud")
	e.SourceIP = str("source_ip")
	e.ActorName = str("actor_name")
	e.ActorUUID = str("actor_uuid")
	e.ResourceName = str("resource_name")
	e.ResourceUUID = str("resource_uuid")
	e.ResourceType = str("resource_type")
	e.Description = str("description")
	e.EventID = str("event_id")
	if v := str("log_category"); v != nil {
		e.LogCategory = auditkit.LogCategory(*v)
	}
	if v := str("actor_type"); v != nil {
		e.ActorType = auditkit.ActorType(*v)
	}
	if v, ok := fields["created"].(json.Number); ok {
		created, err := v.Int64()
		if err != nil {
			t.Fatal(err)
		}
		e.CreatedNS = created
	}
	if attrs, ok := fields["attributes"].(map[string]any); ok {
		e.Attributes = map[string]string{}
		for k, v := range attrs {
			e.Attributes[k] = v.(string)
		}
	}
	return e
}

// asJSON decodes JSON (or re-encodes v) into plain values, numbers kept exact.
func asJSON(t *testing.T, v any) any {
	t.Helper()
	raw, ok := v.(json.RawMessage)
	if !ok {
		var err error
		if raw, err = json.Marshal(v); err != nil {
			t.Fatal(err)
		}
	}
	var out any
	c := golden.Case{"v": raw}
	c.Decode(t, "v", &out)
	return out
}

func TestGoldenDefineEvent(t *testing.T) {
	t.Parallel()
	for _, c := range golden.Load(t, "define_event") {
		t.Run(c.Name(), func(t *testing.T) {
			t.Parallel()
			var fields map[string]any
			var key string
			c.Decode(t, "event", &fields)
			c.Decode(t, "key", &key)
			want := c.Want(t)

			defined, err := auditkit.Define(eventFromPython(t, fields), key)

			if _, wantsError := want["error"]; wantsError {
				if !errors.Is(err, auditkit.ErrInvalidData) {
					t.Fatalf("want ErrInvalidData, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got, wantDefined := asJSON(t, defined), asJSON(t, want["defined"]); !reflect.DeepEqual(got, wantDefined) {
				t.Errorf("defined event\n got %v\nwant %v", got, wantDefined)
			}
			if !defined.Verify(key) {
				t.Error("the event does not verify")
			}
		})
	}
}

func TestGoldenDerivedEventIDs(t *testing.T) {
	t.Parallel()
	for _, c := range golden.Load(t, "event_id") {
		t.Run(c.Name(), func(t *testing.T) {
			t.Parallel()
			var key string
			var want struct {
				EventID string `json:"event_id"`
			}
			c.Decode(t, "key", &key)
			c.Decode(t, "want", &want)
			if got := auditkit.DeriveEventID(key); got != want.EventID {
				t.Errorf("got %s want %s", got, want.EventID)
			}
		})
	}
}

func TestGoldenAttributes(t *testing.T) {
	t.Parallel()
	for _, c := range golden.Load(t, "attributes") {
		t.Run(c.Name(), func(t *testing.T) {
			t.Parallel()
			var input map[string]any
			var want struct{ Output map[string]string }
			c.Decode(t, "input", &input)
			c.Decode(t, "want", &want)
			if got := auditkit.BuildAttributes(input); !reflect.DeepEqual(got, want.Output) {
				t.Errorf("\n got %v\nwant %v", got, want.Output)
			}
		})
	}
}
