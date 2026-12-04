package auditkit_test

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/redactolabs/redacto_audit_log_kit/auditkit"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/factory"
)

// The integration test runs against real stores:
//
//	AUDITKIT_TEST_LOKI_URL=http://localhost:3100 \
//	AUDITKIT_TEST_AUDIT_SERVER_URL=http://<id>:<secret>@localhost:8080/audit \
//	go test -run Integration ./...
//
// Without AUDITKIT_TEST_AUDIT_SERVER_URL only Loki is written and read.
func TestClientIntegration_WriteThenPageEveryStore(t *testing.T) {
	t.Parallel()
	lokiURL, auditServerURL := os.Getenv("AUDITKIT_TEST_LOKI_URL"), os.Getenv("AUDITKIT_TEST_AUDIT_SERVER_URL")
	if testing.Short() || lokiURL == "" {
		t.Skip("set AUDITKIT_TEST_LOKI_URL to run against real stores")
	}
	waitUntilReady(t, lokiURL+"/ready")
	backend := auditkit.StoreLoki
	if auditServerURL != "" {
		backend = auditkit.BackendDual
	}
	client, err := factory.New(factory.Config{
		Backend: backend, LokiBaseURL: lokiURL, AuditServerBaseURL: auditServerURL, SigningKey: goldenKey,
	})
	if err != nil {
		t.Fatal(err)
	}

	org := auditkit.NewEventID()
	const n = 25
	start := time.Now().UnixNano()
	for i := range n {
		event := auditkit.Event{
			OrganizationUUID: &org,
			WorkspaceUUID:    auditkit.String("ws-1"),
			VRMVendorID:      auditkit.String("unknown"),
			ServiceName:      auditkit.String("consent"),
			Action:           auditkit.String("consent.given"),
			ResourceName:     auditkit.String(fmt.Sprintf(`notice "v%d" C:\path\%d`, i, i)),
			Description:      auditkit.String(fmt.Sprintf("probe %d", i)),
			LogCategory:      auditkit.CategoryConsentLifecycle,
			Attributes:       map[string]string{"reason": fmt.Sprintf(`quote " and slash \ %d`, i)},
			CreatedNS:        start + int64(i)*1_000,
		}
		if _, err := client.Log(t.Context(), event); err != nil {
			t.Fatalf("log %d: %v", i, err)
		}
	}

	pages := map[string][]auditkit.Record{}
	for _, store := range client.Stores() {
		records := pageThrough(t, store, auditkit.Query{
			OrganizationUUID: org, ServiceName: "consent", Start: start, End: start + int64(n)*1_000, Limit: 7,
		}, n)
		for i, r := range records {
			want := n - 1 - i
			if r.Message != fmt.Sprintf("probe %d", want) || r.Metadata["resource_name"] != fmt.Sprintf(`notice "v%d" C:\path\%d`, want, want) ||
				r.Attributes["reason"] != fmt.Sprintf(`quote " and slash \ %d`, want) {
				t.Fatalf("%s record %d: %+v", store.Name(), i, r)
			}
		}
		pages[store.Name()] = records
	}
	if auditServerURL != "" {
		for i := range n {
			lokiMeta, auditMeta := maps.Clone(pages["loki"][i].Metadata), pages["audit_server"][i].Metadata
			for k := range lokiMeta {
				if _, ok := auditMeta[k]; !ok && (k == "detected_level" || lokiMeta[k] == "null") {
					delete(lokiMeta, k) // Loki's own level detection, and null labels Loki stores as "null"
				}
			}
			if !reflect.DeepEqual(lokiMeta, auditMeta) || pages["loki"][i].Timestamp != pages["audit_server"][i].Timestamp {
				t.Fatalf("record %d differs:\n loki %v\n audit-server %v", i, lokiMeta, auditMeta)
			}
		}
	}
}

// pageThrough reads every page, retrying the walk until the store has ingested n events.
func pageThrough(t *testing.T, store auditkit.Store, q auditkit.Query, n int) []auditkit.Record {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	retry := time.NewTicker(time.Second)
	defer retry.Stop()
	for {
		records := readAllPages(t, store, q)
		if len(records) == n {
			return records
		}
		select {
		case <-ctx.Done():
			t.Fatalf("%s: %d events, want %d", store.Name(), len(records), n)
		case <-retry.C:
		}
	}
}

func readAllPages(t *testing.T, store auditkit.Store, q auditkit.Query) []auditkit.Record {
	t.Helper()
	var records []auditkit.Record
	for {
		page, err := store.Page(t.Context(), q)
		if err != nil {
			t.Fatalf("%s: %v", store.Name(), err)
		}
		records = append(records, page.Events...)
		if page.NextPageToken == nil {
			return records
		}
		q.PageToken = *page.NextPageToken
	}
}

func waitUntilReady(t *testing.T, url string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	retry := time.NewTicker(time.Second)
	defer retry.Stop()
	for {
		err := probe(ctx, url)
		if err == nil {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("%s not ready: %v", url, err)
		case <-retry.C:
		}
	}
}

func probe(ctx context.Context, url string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}
