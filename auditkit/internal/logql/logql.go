// Package logql builds the LogQL query and query_range parameters for a Query,
// as the Python kit's _generate_logql_query and generate_search_query do. Both
// stores take LogQL. Matchers and filters are written in field-name order.
package logql

import (
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/redactolabs/redacto_audit_log_kit/auditkit"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/internal/pyjson"
)

// Query returns the LogQL for q: label matchers in the stream selector, every
// other filter as a pipeline label filter.
func Query(q auditkit.Query) string {
	fields := q.Fields()
	labels := slices.Concat(auditkit.LabelFields, auditkit.OptionalLabelFields)
	var matchers, filters []string
	for _, name := range sortedKeys(fields) {
		pair := name + "=" + string(pyjson.AppendString(nil, fields[name], false))
		switch {
		case slices.Contains(labels, name):
			matchers = append(matchers, pair)
		case slices.Contains(auditkit.PipelineFilterFields, name):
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
		params.Set("start", strconv.FormatInt(Nanoseconds(q.Start), 10))
	}
	if q.End != 0 {
		params.Set("end", strconv.FormatInt(Nanoseconds(q.End), 10))
	}
	for name, value := range map[string]string{"since": q.Since, "interval": q.Interval, "direction": q.Direction} {
		if value != "" {
			params.Set(name, value)
		}
	}
	return params
}

// Nanoseconds takes a value up to 1e12 as seconds, as the Python kit does.
func Nanoseconds(v int64) int64 {
	if v > 1e12 {
		return v
	}
	return v * 1_000_000_000
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
