package auditkit

import (
	"fmt"
	"time"

	"github.com/redactolabs/redacto_audit_log_kit/auditkit/internal/unixtime"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/signing"
)

// DefinedEvent is the signed event every store is sent, with the same JSON shape
// as the Python kit's define_event dict. A nil label or body is sent as null.
type DefinedEvent struct {
	Timestamp          int64              `json:"timestamp"`
	Body               *string            `json:"body"`
	Labels             map[string]*string `json:"labels"`
	StructuredMetadata map[string]string  `json:"structured_metadata"`
}

// Verify reports whether the event's event_signature matches its content.
func (d DefinedEvent) Verify(signingKey string) bool {
	return signing.Verify(d.signed(), signingKey, d.StructuredMetadata[signing.SignatureKey])
}

func (d DefinedEvent) signed() signing.Event {
	return signing.Event{
		Timestamp: d.Timestamp,
		Body:      d.Body,
		Labels:    d.Labels,
		Metadata:  d.StructuredMetadata,
	}
}

// Define builds and signs the event as events.define_event does, so every store,
// and every kit, gets the same timestamp and signature for it.
func Define(event Event, signingKey string) (DefinedEvent, error) {
	if signingKey == "" {
		return DefinedEvent{}, fmt.Errorf("%w: %s is required", ErrConfiguration, EnvSigningKey)
	}
	if err := event.Validate(); err != nil {
		return DefinedEvent{}, err
	}
	timestamp := time.Now().UnixNano()
	if event.CreatedNS != 0 {
		timestamp = unixtime.Nanoseconds(event.CreatedNS)
	}

	labels := map[string]*string{
		"organization_uuid": event.OrganizationUUID,
		"workspace_uuid":    event.WorkspaceUUID,
		"vrm_vendor_id":     event.VRMVendorID,
		"service_name":      event.ServiceName,
		"kb_id":             event.KBID,
	}
	if event.LogCategory != "" {
		labels["log_category"] = String(string(event.LogCategory))
	}

	metadata := map[string]string{}
	for name, value := range map[string]*string{
		"action":        event.Action,
		"crud":          event.Crud,
		"source_ip":     event.SourceIP,
		"actor_name":    event.ActorName,
		"actor_uuid":    event.ActorUUID,
		"resource_name": event.ResourceName,
		"resource_uuid": event.ResourceUUID,
		"resource_type": event.ResourceType,
		"event_id":      event.EventID,
	} {
		if value != nil {
			metadata[name] = *value
		}
	}
	if event.ActorType != "" {
		metadata["actor_type"] = string(event.ActorType)
	}
	for key, value := range event.Attributes {
		metadata[AttributePrefix+key] = value
	}

	defined := DefinedEvent{
		Timestamp:          timestamp,
		Body:               event.Description,
		Labels:             labels,
		StructuredMetadata: metadata,
	}
	metadata[signing.SignatureKey] = signing.Compute(defined.signed(), signingKey)
	return defined, nil
}
