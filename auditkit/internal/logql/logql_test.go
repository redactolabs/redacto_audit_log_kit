package logql_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/redactolabs/redacto_audit_log_kit/auditkit"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/internal/golden"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/internal/logql"
)

// queryFromPython maps a Python SearchQuery kwargs dict onto Query.
func queryFromPython(t *testing.T, fields map[string]any) auditkit.Query {
	t.Helper()
	str := func(name string) string {
		s, _ := fields[name].(string)
		return s
	}
	num := func(name string) int64 {
		n, ok := fields[name].(json.Number)
		if !ok {
			return 0
		}
		v, err := n.Int64()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	return auditkit.Query{
		OrganizationUUID: str("organization_uuid"), WorkspaceUUID: str("workspace_uuid"),
		VRMVendorID: str("vrm_vendor_id"), ServiceName: str("service_name"), KBID: str("kb_id"),
		Action: str("action"), ActorUUID: str("actor_uuid"), ActorName: str("actor_name"),
		ResourceUUID: str("resource_uuid"), ResourceName: str("resource_name"), ResourceType: str("resource_type"),
		Crud: str("crud"), SourceIP: str("source_ip"), Description: str("description"),
		LogCategory: auditkit.LogCategory(str("log_category")), EventID: str("event_id"),
		ActorType: auditkit.ActorType(str("actor_type")),
		Limit:     int(num("limit")), Start: num("start"), End: num("end"),
		Since: str("since"), Interval: str("interval"), Direction: str("direction"), PageToken: str("page_token"),
	}
}

// parse splits a LogQL query into its matchers and filters, as test_golden.py does.
func parse(t *testing.T, query string) (matchers, filters [][2]string) {
	t.Helper()
	target := &matchers
	for i := 1; i < len(query); {
		switch {
		case query[i] == '}':
			target = &filters
			i++
		case strings.ContainsRune(" ,|", rune(query[i])):
			i++
		default:
			eq := i + strings.IndexByte(query[i:], '=')
			dec := json.NewDecoder(strings.NewReader(query[eq+1:]))
			var value string
			if err := dec.Decode(&value); err != nil {
				t.Fatalf("parse %q: %v", query, err)
			}
			*target = append(*target, [2]string{query[i:eq], value})
			i = eq + 1 + int(dec.InputOffset())
		}
	}
	less := func(s [][2]string) func(i, j int) bool {
		return func(i, j int) bool { return s[i][0] < s[j][0] || (s[i][0] == s[j][0] && s[i][1] < s[j][1]) }
	}
	sort.Slice(matchers, less(matchers))
	sort.Slice(filters, less(filters))
	return matchers, filters
}

func TestGoldenLogQL(t *testing.T) {
	t.Parallel()
	for _, c := range golden.Load(t, "logql") {
		t.Run(c.Name(), func(t *testing.T) {
			t.Parallel()
			var fields map[string]any
			c.Decode(t, "query", &fields)
			want := c.Want(t)
			q := queryFromPython(t, fields)

			err := q.Validate()
			if _, wantsError := want["error"]; wantsError {
				if !errors.Is(err, auditkit.ErrInvalidData) {
					t.Fatalf("want ErrInvalidData, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			limit := q.Limit
			if limit == 0 {
				limit = auditkit.DefaultLimit
			}
			params := logql.Params(q, limit)
			matchers, filters := parse(t, params.Get("query"))
			var wantMatchers, wantFilters [][2]string
			var wantParams map[string]any
			expected := golden.Case{"m": want["matchers"], "f": want["filters"], "p": want["params"]}
			expected.Decode(t, "m", &wantMatchers)
			expected.Decode(t, "f", &wantFilters)
			expected.Decode(t, "p", &wantParams)

			if !samePairs(matchers, wantMatchers) {
				t.Errorf("matchers\n got %v\nwant %v", matchers, wantMatchers)
			}
			if !samePairs(filters, wantFilters) {
				t.Errorf("filters\n got %v\nwant %v", filters, wantFilters)
			}
			params.Del("query")
			gotParams := map[string]string{}
			for k := range params {
				gotParams[k] = params.Get(k)
			}
			wantStrings := map[string]string{}
			for k, v := range wantParams {
				wantStrings[k] = fmt.Sprint(v)
			}
			if !reflect.DeepEqual(gotParams, wantStrings) {
				t.Errorf("params\n got %v\nwant %v", gotParams, wantStrings)
			}
		})
	}
}

func samePairs(a, b [][2]string) bool {
	return len(a) == len(b) && (len(a) == 0 || reflect.DeepEqual(a, b))
}

func TestQueryOrdersMatchersAndFiltersByName(t *testing.T) {
	t.Parallel()
	q := auditkit.Query{ServiceName: "consent", OrganizationUUID: "o", Crud: "create", Action: `a "b"`}

	got := logql.Query(q)

	want := `{organization_uuid="o", service_name="consent"} | action="a \"b\"" | crud="create"`
	if got != want {
		t.Errorf("\n got %s\nwant %s", got, want)
	}
}
