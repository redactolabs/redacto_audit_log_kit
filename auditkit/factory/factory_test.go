package factory_test

import (
	"errors"
	"testing"

	"github.com/redactolabs/redacto_audit_log_kit/auditkit"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/factory"
)

func TestFromEnvReadsTheProcessEnv(t *testing.T) {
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

func TestABadCutoverFailsAtStartup(t *testing.T) {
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

func TestLokiNeedsItsBaseURL(t *testing.T) {
	t.Parallel()
	if _, err := factory.New(factory.Config{SigningKey: "key"}); !errors.Is(err, auditkit.ErrConfiguration) {
		t.Errorf("want ErrConfiguration, got %v", err)
	}
}
