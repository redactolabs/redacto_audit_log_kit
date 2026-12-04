package auditkit

import (
	"fmt"
	"math"

	"github.com/redactolabs/redacto_audit_log_kit/auditkit/internal/unixtime"
)

const (
	MaxLimit     = 1000
	DefaultLimit = 100
)

// Query mirrors redacto_audit_log_kit.schema.SearchQuery. An empty field is
// not filtered on; a zero Limit is DefaultLimit and a zero Start or End is unset.
type Query struct {
	OrganizationUUID string
	WorkspaceUUID    string
	VRMVendorID      string
	ServiceName      string
	KBID             string
	Action           string
	ActorUUID        string
	ActorName        string
	ResourceUUID     string
	ResourceName     string
	ResourceType     string
	Crud             string
	SourceIP         string
	Description      string
	LogCategory      LogCategory
	EventID          string
	ActorType        ActorType

	Limit int
	// Start and End are Unix nanoseconds; like the Python kit, a value up to 1e12 is
	// taken as seconds. End is exclusive.
	Start    int64
	End      int64
	Since    string
	Interval string
	// Direction applies to Events only: Page reads newest first and rejects "forward".
	Direction string
	// PageToken is a Page's NextPageToken, passed back for the next page. It is
	// opaque: never build or parse one.
	PageToken string
}

// Fields returns the filters the query sets, keyed by the Python field name.
func (q Query) Fields() map[string]string {
	all := map[string]string{
		"organization_uuid": q.OrganizationUUID,
		"workspace_uuid":    q.WorkspaceUUID,
		"vrm_vendor_id":     q.VRMVendorID,
		"service_name":      q.ServiceName,
		"kb_id":             q.KBID,
		"action":            q.Action,
		"actor_uuid":        q.ActorUUID,
		"actor_name":        q.ActorName,
		"resource_uuid":     q.ResourceUUID,
		"resource_name":     q.ResourceName,
		"resource_type":     q.ResourceType,
		"crud":              q.Crud,
		"source_ip":         q.SourceIP,
		"description":       q.Description,
		"log_category":      string(q.LogCategory),
		"event_id":          q.EventID,
		"actor_type":        string(q.ActorType),
	}
	set := map[string]string{}
	for k, v := range all {
		if v != "" {
			set[k] = v
		}
	}
	return set
}

// Validate applies the Python kit's SearchQuery validators.
func (q Query) Validate() error {
	if q.Limit < 0 || q.Limit > MaxLimit {
		return fmt.Errorf("%w: limit must be between 1 and %d, or 0 for %d", ErrInvalidData, MaxLimit, DefaultLimit)
	}
	if q.Start < 0 || q.End < 0 {
		return fmt.Errorf("%w: start and end must be between 0 and %d", ErrInvalidData, int64(math.MaxInt64))
	}
	if unixtime.OverflowsAsSeconds(q.Start) || unixtime.OverflowsAsSeconds(q.End) {
		return fmt.Errorf("%w: start or end in seconds overflows nanoseconds", ErrInvalidData)
	}
	switch q.LogCategory {
	case "", CategoryConsentLifecycle, CategorySystemProcessing, CategoryGrievanceRights:
	default:
		return fmt.Errorf("%w: unknown log_category %q", ErrInvalidData, q.LogCategory)
	}
	switch q.ActorType {
	case "", ActorHumanUser, ActorEndUser, ActorServiceAccount, ActorScheduledJob, ActorSystem:
	default:
		return fmt.Errorf("%w: unknown actor_type %q", ErrInvalidData, q.ActorType)
	}
	if q.EventID != "" && !eventIDPattern.MatchString(q.EventID) {
		return fmt.Errorf("%w: event_id must be a lowercase canonical UUID string", ErrInvalidData)
	}
	return nil
}

// Page is one page of events, newest first, the same whichever store was read.
type Page struct {
	Events        []Record `json:"events"`
	NextPageToken *string  `json:"next_page_token"`
}

// Record is one event as read back, with attributes split from the rest of its
// metadata and store escaping undone.
type Record struct {
	Timestamp  int64             `json:"timestamp"`
	Message    string            `json:"message"`
	Metadata   map[string]string `json:"metadata"`
	Attributes map[string]string `json:"attributes"`
}
