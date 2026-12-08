package lokiproto_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/redactolabs/redacto_audit_log_kit/auditkit"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/auditserver"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/internal/golden"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/loki"
)

const secret = "s3cret-client-key"

type fakeStore struct {
	*httptest.Server
	mu    sync.Mutex
	query url.Values
	auth  string
	body  []byte
}

func newFakeStore(t *testing.T, status int, body string) *fakeStore {
	t.Helper()
	f := &fakeStore{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.query = r.URL.Query()
		f.auth = r.Header.Get("Authorization")
		buf := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(buf)
		f.body = buf
		f.mu.Unlock()
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeStore) lastQuery() url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.query
}

func (f *fakeStore) withCredentials() string {
	return strings.Replace(f.URL, "http://", "http://consent:"+secret+"@", 1) + "/audit"
}

func TestPage_MatchesPythonGolden(t *testing.T) {
	t.Parallel()
	for _, c := range golden.Load(t, "page") {
		t.Run(c.Name(), func(t *testing.T) {
			t.Parallel()
			var storeName string
			var escapedBefore *json.Number
			c.Decode(t, "store", &storeName)
			c.Decode(t, "escaped_before", &escapedBefore)
			cutover := int64(0)
			if escapedBefore != nil {
				var err error
				if cutover, err = escapedBefore.Int64(); err != nil {
					t.Fatal(err)
				}
			}
			f := newFakeStore(t, http.StatusOK, string(c["response"]))
			store := newStore(t, storeName, f, cutover)
			want := c.Want(t)

			page, err := store.Page(t.Context(), query(t, c))

			if _, wantsError := want["error"]; wantsError {
				if !errors.Is(err, auditkit.ErrInvalidData) {
					t.Fatalf("want ErrInvalidData, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var sent struct {
				Limit json.Number  `json:"limit"`
				End   *json.Number `json:"end"`
			}
			golden.Case{"s": want["sent"]}.Decode(t, "s", &sent)
			got := f.lastQuery()
			if got.Get("limit") != sent.Limit.String() {
				t.Errorf("sent limit %s, want %s", got.Get("limit"), sent.Limit)
			}
			if wantEnd := ""; sent.End != nil {
				wantEnd = sent.End.String()
				if got.Get("end") != wantEnd {
					t.Errorf("sent end %q, want %q", got.Get("end"), wantEnd)
				}
			} else if got.Has("end") {
				t.Errorf("sent end %q, want none", got.Get("end"))
			}
			if gotPage, wantPage := asJSON(t, page), asJSON(t, want["page"]); !reflect.DeepEqual(gotPage, wantPage) {
				t.Errorf("page\n got %v\nwant %v", gotPage, wantPage)
			}
		})
	}
}

func TestReport_ErrorsMatchPythonGolden(t *testing.T) {
	t.Parallel()
	for _, c := range golden.Load(t, "errors") {
		t.Run(c.Name(), func(t *testing.T) {
			t.Parallel()
			var storeName string
			var status int
			var want struct {
				Permanent bool   `json:"permanent"`
				Hint      string `json:"hint"`
			}
			c.Decode(t, "store", &storeName)
			c.Decode(t, "status", &status)
			c.Decode(t, "want", &want)
			f := newFakeStore(t, status, "store said no")

			_, err := newStore(t, storeName, f, 0).Report(t.Context(), definedEvent())

			var storeErr *auditkit.StoreError
			if !errors.As(err, &storeErr) || !errors.Is(err, auditkit.ErrExternalService) {
				t.Fatalf("want a StoreError wrapping ErrExternalService, got %v", err)
			}
			if storeErr.Permanent != want.Permanent || storeErr.Hint != want.Hint || storeErr.StatusCode != status {
				t.Errorf("got status %d permanent %v hint %q, want permanent %v hint %q",
					storeErr.StatusCode, storeErr.Permanent, storeErr.Hint, want.Permanent, want.Hint)
			}
			if auditkit.IsRetryable(err) == want.Permanent {
				t.Errorf("IsRetryable %v for permanent %v", auditkit.IsRetryable(err), want.Permanent)
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("the error carries the client secret: %v", err)
			}
		})
	}
}

func newStore(t *testing.T, name string, f *fakeStore, escapedBefore int64) auditkit.Store {
	t.Helper()
	var store auditkit.Store
	var err error
	switch name {
	case auditkit.StoreLoki:
		store, err = loki.New(loki.Config{BaseURL: f.URL, MetadataEscapedBeforeNS: escapedBefore})
	case auditkit.StoreAuditServer:
		store, err = auditserver.New(auditserver.Config{BaseURL: f.withCredentials()})
	default:
		t.Fatalf("unknown store %q", name)
	}
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func query(t *testing.T, c golden.Case) auditkit.Query {
	t.Helper()
	var fields struct {
		OrganizationUUID string      `json:"organization_uuid"`
		ServiceName      string      `json:"service_name"`
		Limit            json.Number `json:"limit"`
		PageToken        string      `json:"page_token"`
		Direction        string      `json:"direction"`
	}
	c.Decode(t, "query", &fields)
	q := auditkit.Query{
		OrganizationUUID: fields.OrganizationUUID, ServiceName: fields.ServiceName,
		PageToken: fields.PageToken, Direction: fields.Direction,
	}
	if fields.Limit != "" {
		limit, err := fields.Limit.Int64()
		if err != nil {
			t.Fatal(err)
		}
		q.Limit = int(limit)
	}
	return q
}

func definedEvent() auditkit.DefinedEvent {
	event, err := auditkit.Define(auditkit.Event{
		OrganizationUUID: auditkit.String("org-1"),
		ServiceName:      auditkit.String("consent"),
		Description:      auditkit.String("consent granted"),
		CreatedNS:        1_795_219_200_000_000_000,
	}, "golden-signing-key")
	if err != nil {
		panic(err)
	}
	return event
}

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
	golden.Case{"v": raw}.Decode(t, "v", &out)
	return out
}
