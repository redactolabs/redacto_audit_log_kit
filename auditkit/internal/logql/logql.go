// Package logql builds the LogQL query and query_range parameters for a Query,
// as the Python kit's _generate_logql_query and generate_search_query do. Both
// stores take LogQL. Matchers and filters are written in field-name order.
package logql

import (
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/redactolabs/redacto_audit_log_kit/auditkit"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/internal/pyjson"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/internal/unixtime"
)

// Query returns the LogQL for q: label matchers in the stream selector, every
// other filter as a pipeline label filter.
func Query(q auditkit.Query) string {
	fields := q.Fields()
	var matchers, filters []string
	for _, name := range sortedKeys(fields) {
		pair := name + "=" + string(pyjson.AppendString(nil, fields[name]))
		switch {
		case IsLabel(name):
			matchers = append(matchers, pair)
		case isPipelineFilter(name):
			filters = append(filters, pair)
		}
	}
	out := "{" + strings.Join(matchers, ", ") + "}"
	if len(filters) > 0 {
		out += " | " + strings.Join(filters, " | ")
	}
	return out
}

// Params returns the query_range parameters for q, with limit given separately
// so a caller can ask for one more row than it returns.
func Params(q auditkit.Query, limit int) url.Values {
	params := url.Values{}
	params.Set("query", Query(q))
	params.Set("limit", strconv.Itoa(limit))
	if q.Start != 0 {
		params.Set("start", strconv.FormatInt(unixtime.Nanoseconds(q.Start), 10))
	}
	if q.End != 0 {
		params.Set("end", strconv.FormatInt(unixtime.Nanoseconds(q.End), 10))
	}
	for name, value := range map[string]string{"since": q.Since, "interval": q.Interval, "direction": q.Direction} {
		if value != "" {
			params.Set(name, value)
		}
	}
	return params
}

// IsLabel reports whether an event field is a stream label, as the Python kit's
// label_fields and optional_label_fields; every other field is structured metadata.
func IsLabel(field string) bool {
	switch field {
	case "organization_uuid", "workspace_uuid", "vrm_vendor_id", "service_name", "kb_id", "log_category":
		return true
	}
	return false
}

func isPipelineFilter(field string) bool {
	switch field {
	case "source_ip", "resource_type", "description", "action", "crud", "actor_name",
		"actor_uuid", "resource_name", "resource_uuid", "event_id", "actor_type":
		return true
	}
	return false
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
