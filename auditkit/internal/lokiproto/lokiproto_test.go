package lokiproto_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/redactolabs/redacto_audit_log_kit/auditkit"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/auditserver"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/internal/lokiproto"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/loki"
)

type tiedEvent struct {
	timestamp int64
	signature string
}

func TestReport_PushesDefinedEventAsLokiStream(t *testing.T) {
	t.Parallel()
	f := newFakeStore(t, http.StatusNoContent, "")
	store, err := loki.New(loki.Config{BaseURL: f.URL + "//"})
	if err != nil {
		t.Fatal(err)
	}
	event := definedEvent()

	result, err := store.Report(t.Context(), event)

	if err != nil || result.StatusCode != http.StatusNoContent || result.Store != "loki" {
		t.Fatalf("got %+v, %v", result, err)
	}
	var push struct {
		Streams []struct {
			Stream map[string]*string  `json:"stream"`
			Values [][]json.RawMessage `json:"values"`
		} `json:"streams"`
	}
	if err := json.Unmarshal(f.body, &push); err != nil {
		t.Fatal(err)
	}
	stream := push.Streams[0]
	if stream.Stream["kb_id"] != nil || *stream.Stream["service_name"] != "consent" {
		t.Errorf("labels %v: an unset label must be null", stream.Stream)
	}
	var ts, body string
	var metadata map[string]string
	_ = json.Unmarshal(stream.Values[0][0], &ts)
	_ = json.Unmarshal(stream.Values[0][1], &body)
	_ = json.Unmarshal(stream.Values[0][2], &metadata)
	if ts != "1795219200000000000" || body != "consent granted" || metadata["event_signature"] == "" {
		t.Errorf("value [%s %s %v]", ts, body, metadata)
	}
}

func TestAuditServerReport_SendsCredentialsAsBasicAuth(t *testing.T) {
	t.Parallel()
	f := newFakeStore(t, http.StatusNoContent, "")
	store, err := auditserver.New(auditserver.Config{BaseURL: f.withCredentials() + "/"})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := store.Report(t.Context(), definedEvent()); err != nil {
		t.Fatal(err)
	}

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://x", nil)
	req.SetBasicAuth("consent", secret)
	if f.auth != req.Header.Get("Authorization") {
		t.Errorf("Authorization %q", f.auth)
	}
	if got := store.URL("/loki/api/v1/push"); !strings.HasSuffix(got, "/audit/loki/api/v1/push") {
		t.Errorf("push URL %s", got)
	}
}

func TestReport_UnreachableStoreRetryableWithoutSecret(t *testing.T) {
	t.Parallel()
	f := newFakeStore(t, http.StatusNoContent, "")
	url := f.withCredentials()
	f.Close()
	store, err := auditserver.New(auditserver.Config{BaseURL: url})
	if err != nil {
		t.Fatal(err)
	}

	_, err = store.Report(t.Context(), definedEvent())

	if !errors.Is(err, auditkit.ErrConnection) || !auditkit.IsRetryable(err) {
		t.Fatalf("want a retryable ErrConnection, got %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("the error carries the client secret: %v", err)
	}
}

func TestEvents_RawJSONAndBadQueryRejected(t *testing.T) {
	t.Parallel()
	f := newFakeStore(t, http.StatusOK, `{"status":"success","data":{"result":[]}}`)
	store, _ := loki.New(loki.Config{BaseURL: f.URL})

	raw, err := store.Events(t.Context(), auditkit.Query{OrganizationUUID: "o", Limit: 5})
	if err != nil || !strings.Contains(string(raw), `"success"`) || f.lastQuery().Get("limit") != "5" {
		t.Fatalf("got %s, %v, limit %s", raw, err, f.lastQuery().Get("limit"))
	}
	if _, err := store.Events(t.Context(), auditkit.Query{Limit: auditkit.MaxLimit + 1}); !errors.Is(err, auditkit.ErrInvalidData) {
		t.Errorf("limit over the max: %v", err)
	}
}

func TestPage_MalformedResponseIsProcessingError(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"not json":      `<html>`,
		"short value":   `{"data":{"result":[{"stream":{},"values":[["1"]]}]}}`,
		"bad timestamp": `{"data":{"result":[{"stream":{},"values":[["soon","m"]]}]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFakeStore(t, http.StatusOK, body)
			store, _ := loki.New(loki.Config{BaseURL: f.URL})

			if _, err := store.Page(t.Context(), auditkit.Query{}); !errors.Is(err, auditkit.ErrEventProcessing) {
				t.Errorf("want ErrEventProcessing, got %v", err)
			}
		})
	}
}

func TestNew_BadBaseURLFails(t *testing.T) {
	t.Parallel()
	for name, base := range map[string]string{"empty": "", "no scheme": "loki:3100", "ftp": "ftp://loki"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := lokiproto.New(lokiproto.Config{Name: "loki", BaseURLEnv: "LOKI_BASE_URL", BaseURL: base}); !errors.Is(err, auditkit.ErrConfiguration) {
				t.Errorf("want ErrConfiguration, got %v", err)
			}
		})
	}
}

func TestAuditServerNew_NoCredentialsFailsWithoutEchoingURL(t *testing.T) {
	t.Parallel()
	for name, base := range map[string]string{
		"none":         "http://audit-server:8080/audit",
		"no secret":    "http://consent@audit-server:8080/audit",
		"blank secret": "http://consent:%20@audit-server:8080/audit",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := auditserver.New(auditserver.Config{BaseURL: base})
			if !errors.Is(err, auditkit.ErrConfiguration) || strings.Contains(err.Error(), "audit-server:8080") {
				t.Errorf("got %v", err)
			}
		})
	}
}

func TestLokiPage_UnescapesOnlyBeforeCutover(t *testing.T) {
	t.Parallel()
	body := `{"data":{"result":[{"stream":{"resource_name":"a \\\"b\\\""},"values":[["30","new"],["10","old"]]}]}}`
	f := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
	t.Cleanup(f.Close)
	store, _ := loki.New(loki.Config{BaseURL: f.URL, MetadataEscapedBeforeNS: 20})

	page, err := store.Page(t.Context(), auditkit.Query{})

	if err != nil {
		t.Fatal(err)
	}
	if page.Events[0].Metadata["resource_name"] != `a \"b\"` || page.Events[1].Metadata["resource_name"] != `a "b"` {
		t.Errorf("got %q and %q", page.Events[0].Metadata["resource_name"], page.Events[1].Metadata["resource_name"])
	}
}

func TestReport_CancelledCallerDistinguishableFromOutage(t *testing.T) {
	t.Parallel()
	f := newFakeStore(t, http.StatusNoContent, "")
	store, err := auditserver.New(auditserver.Config{BaseURL: f.withCredentials()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err = store.Report(ctx, definedEvent())

	if !errors.Is(err, context.Canceled) || !errors.Is(err, auditkit.ErrConnection) {
		t.Fatalf("want ErrConnection caused by context.Canceled, got %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("the error carries the client secret: %v", err)
	}
}

func TestPage_EpochTokenEndsWithoutQuery(t *testing.T) {
	t.Parallel()
	f := newFakeStore(t, http.StatusOK, `{"data":{"result":[]}}`)
	store, _ := loki.New(loki.Config{BaseURL: f.URL})

	page, err := store.Page(t.Context(), auditkit.Query{PageToken: "0"})

	if err != nil || len(page.Events) != 0 || page.NextPageToken != nil || f.lastQuery() != nil {
		t.Errorf("got %+v, %v, query %v", page, err, f.lastQuery())
	}
}

func TestPage_TieAcrossPagesReturnsEveryEventOnce(t *testing.T) {
	t.Parallel()
	const ts = 1_795_219_200_000_000_000
	f := newLokiLikeStore(t, []tiedEvent{{ts + 10, "x"}, {ts, "a"}, {ts, "b"}, {ts, "c"}, {ts, "d"}, {ts - 10, "e"}})
	for _, limit := range []int{1, 2, 3, 5} {
		t.Run(strconv.Itoa(limit), func(t *testing.T) {
			t.Parallel()
			store, err := loki.New(loki.Config{BaseURL: f.URL})
			if err != nil {
				t.Fatal(err)
			}
			var signatures []string
			var timestamps []int64
			q := auditkit.Query{Limit: limit}
			for range 10 {
				page, err := store.Page(t.Context(), q)
				if err != nil {
					t.Fatal(err)
				}
				for _, e := range page.Events {
					signatures = append(signatures, e.Metadata["event_signature"])
					timestamps = append(timestamps, e.Timestamp)
				}
				if page.NextPageToken == nil {
					break
				}
				q.PageToken = *page.NextPageToken
			}

			slices.Sort(signatures)
			if !slices.Equal(signatures, []string{"a", "b", "c", "d", "e", "x"}) {
				t.Errorf("got %v, want every event once", signatures)
			}
			if !slices.IsSortedFunc(timestamps, func(a, b int64) int { return int(b - a) }) {
				t.Errorf("timestamps not newest first: %v", timestamps)
			}
		})
	}
}

// newLokiLikeStore answers query_range as Loki does: the newest limit events before
// end, taking events that share a timestamp at the cut in its own order, not Page's.
func newLokiLikeStore(t *testing.T, events []tiedEvent) *httptest.Server {
	t.Helper()
	sort.Slice(events, func(i, j int) bool {
		a, b := events[i], events[j]
		return a.timestamp > b.timestamp || (a.timestamp == b.timestamp && a.signature < b.signature)
	})
	f := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		end, _ := strconv.ParseInt(r.URL.Query().Get("end"), 10, 64)
		var result []any
		for _, e := range events {
			if len(result) == limit {
				break
			}
			if end == 0 || e.timestamp < end {
				result = append(result, map[string]any{
					"stream": map[string]string{"event_signature": e.signature},
					"values": [][]string{{strconv.FormatInt(e.timestamp, 10), "line"}},
				})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"result": result}})
	}))
	t.Cleanup(f.Close)
	return f
}
