package auditkit

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/redactolabs/redacto_audit_log_kit/auditkit/internal/pyjson"
)

const (
	MaxDroppedReportBytes = 1024
	DroppedAttributesKey  = "dropped_attributes"
)

var invalidKeyCharacters = regexp.MustCompile(`[^a-z0-9_]`)

// BuildAttributes turns arbitrary values into attributes that pass Validate, as
// attributes.build_attributes does: keys normalized, values stringified the way
// Python's str and json.dumps write them, oversized values truncated, and what
// does not fit listed under dropped_attributes. Nil values are left out.
func BuildAttributes(fields map[string]any) map[string]string {
	rawKeys := make([]string, 0, len(fields))
	for k := range fields {
		rawKeys = append(rawKeys, k)
	}
	sort.Strings(rawKeys)

	candidates := map[string]string{}
	sources := map[string]string{}
	var dropped []string
	for _, raw := range rawKeys {
		value, ok := AttributeValue(fields[raw])
		if !ok {
			continue
		}
		key := AttributeKey(raw)
		if source, seen := sources[key]; seen {
			dropped = append(dropped, source)
		}
		sources[key] = raw
		candidates[key] = truncateAttributeValue(value)
	}

	keys := make([]string, 0, len(candidates))
	for k := range candidates {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	attributes := map[string]string{}
	used := 0
	for _, key := range keys {
		value := candidates[key]
		size := len(AttributePrefix) + len(key) + len(value)
		if used+size > MaxAttributesBytes-MaxDroppedReportBytes || len(attributes) >= MaxAttributes-1 {
			dropped = append(dropped, key)
			continue
		}
		attributes[key] = value
		used += size
	}
	if len(dropped) > 0 {
		attributes[DroppedAttributesKey] = droppedReport(dropped)
	}
	return attributes
}

// AttributeKey normalizes a key as attributes.attribute_key does.
func AttributeKey(raw string) string {
	// Python lowercases U+0130 to "i" plus a combining dot; Go to "i" alone.
	lowered := strings.ToLower(strings.ReplaceAll(raw, "İ", "i̇"))
	key := invalidKeyCharacters.ReplaceAllString(lowered, "_")
	if key == "" || key[0] < 'a' || key[0] > 'z' {
		key = "k_" + key
	}
	if len(key) > MaxAttributeKeyLength {
		key = key[:MaxAttributeKeyLength]
	}
	return key
}

// AttributeValue stringifies v as attributes.attribute_value does; ok is false for
// nil, including a nil pointer, which is Python's None.
func AttributeValue(v any) (string, bool) {
	rv := reflect.ValueOf(v)
	for rv.IsValid() && (rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Interface) {
		if rv.IsNil() {
			return "", false
		}
		rv = rv.Elem()
	}
	if !rv.IsValid() {
		return "", false
	}
	v = rv.Interface()
	switch x := v.(type) {
	case nil:
		return "", false
	case string:
		return x, true
	case bool:
		return strconv.FormatBool(x), true
	case json.Number:
		if !strings.ContainsAny(x.String(), ".eE") {
			return x.String(), true
		}
		f, err := x.Float64()
		if err != nil {
			return x.String(), true
		}
		return pyjson.Float(f), true
	case time.Time:
		return pyjson.Datetime(x), true
	case fmt.Stringer:
		return x.String(), true
	}
	switch rv.Kind() {
	case reflect.Float32, reflect.Float64:
		return pyjson.Float(rv.Float()), true
	case reflect.Map, reflect.Slice, reflect.Array:
		return string(pyjson.AppendValue(nil, v)), true
	default:
		return fmt.Sprintf("%v", v), true
	}
}

func truncateAttributeValue(v string) string {
	if len(v) <= MaxAttributeValueBytes {
		return v
	}
	marker := fmt.Sprintf("...[truncated %d bytes]", len(v))
	cut := MaxAttributeValueBytes - len(marker)
	for cut > 0 && !utf8.RuneStart(v[cut]) {
		cut--
	}
	return v[:cut] + marker
}

func droppedReport(dropped []string) string {
	report := strings.Join(dropped, ",")
	if len(report) <= MaxDroppedReportBytes-len(AttributePrefix)-len(DroppedAttributesKey) {
		return report
	}
	return fmt.Sprintf("%d attributes", len(dropped))
}
