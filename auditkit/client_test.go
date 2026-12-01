package auditkit_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/redactolabs/redacto_audit_log_kit/auditkit"
)

// memStore records what it is sent and fails with err when set.
type memStore struct {
	name     string
	err      error
	reported []auditkit.DefinedEvent
	queried  int
}

func (m *memStore) Name() string { return m.name }

func (m *memStore) Report(_ context.Context, e auditkit.DefinedEvent) (auditkit.Result, error) {
	m.reported = append(m.reported, e)
	if m.err != nil {
		return auditkit.Result{}, m.err
	}
	return auditkit.Result{Store: m.name, StatusCode: 204}, nil
}

func (m *memStore) Events(context.Context, auditkit.Query) (json.RawMessage, error) {
	m.queried++
	return json.RawMessage(`{}`), nil
}

func (m *memStore) Page(context.Context, auditkit.Query) (auditkit.Page, error) {
	m.queried++
	return auditkit.Page{}, nil
}

func rejected(store string, status int, permanent bool) error {
	return &auditkit.StoreError{Store: store, StatusCode: status, Permanent: permanent, Err: auditkit.ErrExternalService}
}

func unreachable(store string) error {
	return &auditkit.StoreError{Store: store, Body: "dial tcp: connection refused", Err: auditkit.ErrConnection}
}

func anEvent() auditkit.Event {
	return auditkit.Event{
		OrganizationUUID: auditkit.String("org-1"),
		ServiceName:      auditkit.String("consent"),
		Description:      auditkit.String("x"),
		CreatedNS:        1_795_219_200_000_000_000,
	}
}

func dual(t *testing.T, lokiErr, auditServerErr error) (*auditkit.Client, *memStore, *memStore) {
	t.Helper()
	loki := &memStore{name: auditkit.StoreLoki, err: lokiErr}
	auditServer := &memStore{name: auditkit.StoreAuditServer, err: auditServerErr}
	client, err := auditkit.NewClient([]auditkit.Store{loki, auditServer}, loki, goldenKey)
	if err != nil {
		t.Fatal(err)
	}
	return client, loki, auditServer
}

func TestLogSendsTheSameEventToEveryStoreInOrder(t *testing.T) {
	t.Parallel()
	client, loki, auditServer := dual(t, nil, nil)

	results, err := client.Log(t.Context(), anEvent())

	if err != nil {
		t.Fatal(err)
	}
	if len(loki.reported) != 1 || !reflect.DeepEqual(loki.reported, auditServer.reported) {
		t.Fatalf("stores got different events: %v vs %v", loki.reported, auditServer.reported)
	}
	if names := []string{results[0].Store, results[1].Store}; !reflect.DeepEqual(names, []string{"loki", "audit_server"}) {
		t.Errorf("results in order %v", names)
	}
}

func TestAFailingStoreDoesNotStopTheOthers(t *testing.T) {
	t.Parallel()
	client, _, auditServer := dual(t, rejected("loki", 500, false), nil)

	results, err := client.Log(t.Context(), anEvent())

	if len(auditServer.reported) != 1 || len(results) != 1 || results[0].Store != "audit_server" {
		t.Fatalf("audit-server was not written: %v", results)
	}
	var storeErr *auditkit.StoreError
	if !errors.As(err, &storeErr) || storeErr.Store != "loki" {
		t.Fatalf("want loki's error, got %v", err)
	}
	var report *auditkit.ReportError
	if errors.As(err, &report) {
		t.Error("a single failure came back as a ReportError")
	}
}

func TestARetryableFailureComesAheadOfAPermanentOne(t *testing.T) {
	t.Parallel()
	for name, auditServerErr := range map[string]error{
		"503":     rejected("audit_server", 503, false),
		"timeout": unreachable("audit_server"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			client, _, _ := dual(t, rejected("loki", 400, true), auditServerErr)

			_, err := client.Log(t.Context(), anEvent())

			var report *auditkit.ReportError
			if !errors.As(err, &report) || len(report.Errors) != 2 {
				t.Fatalf("want a ReportError with both failures, got %v", err)
			}
			var first *auditkit.StoreError
			if !errors.As(err, &first) || first.Store != "audit_server" {
				t.Errorf("errors.As found %v first, want audit_server", first)
			}
			if !auditkit.IsRetryable(err) {
				t.Error("not retryable although audit-server can still take the event")
			}
		})
	}
}

func TestWhenEveryFailureIsPermanentTheErrorIsNotRetryable(t *testing.T) {
	t.Parallel()
	client, _, _ := dual(t, rejected("loki", 400, true), rejected("audit_server", 403, true))

	_, err := client.Log(t.Context(), anEvent())

	if auditkit.IsRetryable(err) {
		t.Error("retryable although no store can take the event")
	}
	if !errors.Is(err, auditkit.ErrExternalService) {
		t.Errorf("does not wrap ErrExternalService: %v", err)
	}
}

func TestAnInvalidEventReachesNoStore(t *testing.T) {
	t.Parallel()
	client, loki, auditServer := dual(t, nil, nil)
	event := anEvent()
	event.EventID = auditkit.String("not-a-uuid")

	_, err := client.Log(t.Context(), event)

	if !errors.Is(err, auditkit.ErrInvalidData) || len(loki.reported)+len(auditServer.reported) != 0 {
		t.Fatalf("got %v with %d pushes", err, len(loki.reported)+len(auditServer.reported))
	}
}

func TestReadsGoToTheReader(t *testing.T) {
	t.Parallel()
	loki := &memStore{name: "loki"}
	auditServer := &memStore{name: "audit_server"}
	client, err := auditkit.NewClient([]auditkit.Store{loki, auditServer}, auditServer, goldenKey)
	if err != nil {
		t.Fatal(err)
	}

	_, _ = client.Page(t.Context(), auditkit.Query{})
	_, _ = client.Events(t.Context(), auditkit.Query{})

	if loki.queried != 0 || auditServer.queried != 2 {
		t.Errorf("loki read %d times, audit-server %d", loki.queried, auditServer.queried)
	}
}

func TestNewClientRefusesABadSetup(t *testing.T) {
	t.Parallel()
	loki := &memStore{name: "loki"}
	for name, build := range map[string]func() (*auditkit.Client, error){
		"no stores": func() (*auditkit.Client, error) { return auditkit.NewClient(nil, loki, goldenKey) },
		"reader not written": func() (*auditkit.Client, error) {
			return auditkit.NewClient([]auditkit.Store{loki}, &memStore{}, goldenKey)
		},
		"no signing key": func() (*auditkit.Client, error) { return auditkit.NewClient([]auditkit.Store{loki}, loki, "") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := build(); !errors.Is(err, auditkit.ErrConfiguration) {
				t.Errorf("want ErrConfiguration, got %v", err)
			}
		})
	}
}

func TestDefineStampsAnUnsetTime(t *testing.T) {
	t.Parallel()
	event := anEvent()
	event.CreatedNS = 0

	defined, err := auditkit.Define(event, goldenKey)

	if err != nil || defined.Timestamp == 0 || !defined.Verify(goldenKey) {
		t.Fatalf("got %v, %v", defined.Timestamp, err)
	}
}

func TestNewEventIDIsAVersion7UUID(t *testing.T) {
	t.Parallel()
	id := auditkit.NewEventID()
	event := anEvent()
	event.EventID = &id

	if err := event.Validate(); err != nil || id[14] != '7' || !containsRune("89ab", rune(id[19])) {
		t.Errorf("%s: %v", id, err)
	}
	if id == auditkit.NewEventID() {
		t.Error("two IDs are equal")
	}
}

func containsRune(s string, r rune) bool {
	for _, c := range s {
		if c == r {
			return true
		}
	}
	return false
}
