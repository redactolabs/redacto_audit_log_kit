package factory_test

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/redactolabs/redacto_audit_log_kit/auditkit"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/factory"
)

func TestFromEnv_ReadsProcessEnv(t *testing.T) {
	t.Setenv(auditkit.EnvBackend, "dual")
	t.Setenv(auditkit.EnvReadFrom, "audit_server")
	t.Setenv(auditkit.EnvLokiBaseURL, "http://loki:3100")
	t.Setenv(auditkit.EnvAuditServerBaseURL, "http://consent:secret@audit-server:8080/audit")
	t.Setenv(auditkit.EnvSigningKey, "key")
	t.Setenv(auditkit.EnvLokiMetadataEscapedBeforeNS, "")

	client, err := factory.FromEnv()

	if err != nil {
		t.Fatal(err)
	}
	if len(client.Stores()) != 2 || client.Reader().Name() != auditkit.StoreAuditServer {
		t.Errorf("stores %d reader %s", len(client.Stores()), client.Reader().Name())
	}
}

func TestConfigFromEnv_BadCutoverFails(t *testing.T) {
	t.Parallel()
	for _, value := range []string{"soon", "-1", "0"} {
		t.Run(value, func(t *testing.T) {
			t.Parallel()
			env := map[string]string{auditkit.EnvLokiMetadataEscapedBeforeNS: value}
			if _, err := factory.ConfigFromEnv(func(k string) (string, bool) { v, ok := env[k]; return v, ok }); !errors.Is(err, auditkit.ErrConfiguration) {
				t.Errorf("want ErrConfiguration, got %v", err)
			}
		})
	}
}

func TestNew_LokiWithoutBaseURLFails(t *testing.T) {
	t.Parallel()
	if _, err := factory.New(factory.Config{SigningKey: "key"}); !errors.Is(err, auditkit.ErrConfiguration) {
		t.Errorf("want ErrConfiguration, got %v", err)
	}
}

func TestNew_UnwrittenAuditServerURLWarns(t *testing.T) {
	t.Parallel()
	for backend, warns := range map[string]bool{"loki": true, "dual": false} {
		t.Run(backend, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer

			_, err := factory.New(factory.Config{
				Backend:            backend,
				LokiBaseURL:        "http://loki:3100",
				AuditServerBaseURL: "http://consent:s3cret@audit-server:8080/audit",
				SigningKey:         "key",
				Logger:             slog.New(slog.NewTextHandler(&logs, nil)),
			})

			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(logs.String(), "audit_server_base_url_ignored"); got != warns {
				t.Errorf("warned %v, want %v: %s", got, warns, logs.String())
			}
			if strings.Contains(logs.String(), "s3cret") {
				t.Errorf("the warning carries the client secret: %s", logs.String())
			}
		})
	}
}
