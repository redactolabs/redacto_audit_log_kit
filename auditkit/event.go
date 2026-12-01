package auditkit

import (
	"fmt"
	"regexp"
)

type LogCategory string

const (
	CategoryConsentLifecycle LogCategory = "consent_lifecycle"
	CategorySystemProcessing LogCategory = "system_processing"
	CategoryGrievanceRights  LogCategory = "grievance_rights"
)

type ActorType string

const (
	ActorHumanUser      ActorType = "human_user"
	ActorEndUser        ActorType = "end_user"
	ActorServiceAccount ActorType = "service_account"
	ActorScheduledJob   ActorType = "scheduled_job"
	ActorSystem         ActorType = "system"
)

const (
	AttributePrefix        = "attr_"
	MaxAttributes          = 100
	MaxAttributeKeyLength  = 64
	MaxAttributeValueBytes = 8192
	MaxAttributesBytes     = 49152
)

// The event contract: which fields are stream labels and which are queried with a
// pipeline filter. Everything else travels as structured metadata.
var (
	LabelFields          = []string{"organization_uuid", "workspace_uuid", "vrm_vendor_id", "service_name", "kb_id"}
	OptionalLabelFields  = []string{"log_category"}
	PipelineFilterFields = []string{
		"source_ip", "resource_type", "description", "action", "crud", "actor_name",
		"actor_uuid", "resource_name", "resource_uuid", "event_id", "actor_type",
	}
)

var (
	attributeKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	eventIDPattern      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// Event mirrors redacto_audit_log_kit.schema.AuditEvent. A nil field is Python's
// None: a nil label is sent as null and a nil metadata field is left out, while
// an empty string is sent as "". Use String for literals.
type Event struct {
	OrganizationUUID *string
	WorkspaceUUID    *string
	VRMVendorID      *string
	ServiceName      *string
	KBID             *string
	Action           *string
	Crud             *string
	SourceIP         *string
	ActorName        *string
	ActorUUID        *string
	ResourceName     *string
	ResourceUUID     *string
	ResourceType     *string
	Description      *string
	// CreatedNS is Unix nanoseconds; like the Python kit, a value up to 1e12 is taken
	// as seconds. Zero stamps the time at Define; stamp it when the event is built
	// instead, so a retried push carries the same timestamp and signature and each
	// store keeps it once.
	CreatedNS   int64
	LogCategory LogCategory
	EventID     *string
	ActorType   ActorType
	Attributes  map[string]string
}

// String returns a pointer to s, for Event fields.
func String(s string) *string { return &s }

// Validate applies the Python kit's AuditEvent validators.
func (e *Event) Validate() error {
	switch e.LogCategory {
	case "", CategoryConsentLifecycle, CategorySystemProcessing, CategoryGrievanceRights:
	default:
		return fmt.Errorf("%w: unknown log_category %q", ErrInvalidData, e.LogCategory)
	}
	switch e.ActorType {
	case "", ActorHumanUser, ActorEndUser, ActorServiceAccount, ActorScheduledJob, ActorSystem:
	default:
		return fmt.Errorf("%w: unknown actor_type %q", ErrInvalidData, e.ActorType)
	}
	if e.EventID != nil && !eventIDPattern.MatchString(*e.EventID) {
		return fmt.Errorf("%w: event_id must be a lowercase canonical UUID string", ErrInvalidData)
	}
	if overflowsAsSeconds(e.CreatedNS) {
		return fmt.Errorf("%w: created in seconds overflows nanoseconds", ErrInvalidData)
	}
	return validateAttributes(e.Attributes)
}

// overflowsAsSeconds reports whether v, taken as seconds (up to 1e12), no longer
// fits in int64 nanoseconds.
func overflowsAsSeconds(v int64) bool {
	return v > maxTimestamp/1_000_000_000 && v <= 1e12
}

func validateAttributes(attributes map[string]string) error {
	if attributes == nil {
		return nil
	}
	if len(attributes) > MaxAttributes {
		return fmt.Errorf("%w: attributes accepts at most %d keys", ErrInvalidData, MaxAttributes)
	}
	total := 0
	for key, value := range attributes {
		if len([]rune(key)) > MaxAttributeKeyLength || !attributeKeyPattern.MatchString(key) {
			return fmt.Errorf("%w: attribute key %q must match %s and be at most %d characters",
				ErrInvalidData, key, attributeKeyPattern, MaxAttributeKeyLength)
		}
		if len(value) > MaxAttributeValueBytes {
			return fmt.Errorf("%w: attribute %q is %d bytes; values are capped at %d bytes (use BuildAttributes)",
				ErrInvalidData, key, len(value), MaxAttributeValueBytes)
		}
		total += len(AttributePrefix) + len(key) + len(value)
	}
	if total > MaxAttributesBytes {
		return fmt.Errorf("%w: attributes total %d bytes; capped at %d bytes (use BuildAttributes)",
			ErrInvalidData, total, MaxAttributesBytes)
	}
	return nil
}
