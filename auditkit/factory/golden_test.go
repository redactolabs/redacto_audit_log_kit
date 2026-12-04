package factory_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/redactolabs/redacto_audit_log_kit/auditkit"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/factory"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/internal/golden"
)

func TestNew_EnvMatchesPythonGolden(t *testing.T) {
	t.Parallel()
	for _, c := range golden.Load(t, "env") {
		t.Run(c.Name(), func(t *testing.T) {
			t.Parallel()
			var env map[string]string
			var want struct {
				Writers  []string `json:"writers"`
				Reader   string   `json:"reader"`
				BaseURLs []string `json:"base_urls"`
				Error    string   `json:"error"`
			}
			c.Decode(t, "env", &env)
			c.Decode(t, "want", &want)

			cfg, err := factory.ConfigFromEnv(func(name string) (string, bool) { v, ok := env[name]; return v, ok })
			var client *auditkit.Client
			if err == nil {
				client, err = factory.New(cfg)
			}

			if want.Error != "" {
				if !errors.Is(err, auditkit.ErrConfiguration) {
					t.Fatalf("want ErrConfiguration, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var writers, baseURLs []string
			for _, s := range client.Stores() {
				writers = append(writers, s.Name())
				baseURLs = append(baseURLs, s.(interface{ BaseURL() string }).BaseURL())
			}
			if !reflect.DeepEqual(writers, want.Writers) || client.Reader().Name() != want.Reader {
				t.Errorf("writers %v reader %s, want %v %s", writers, client.Reader().Name(), want.Writers, want.Reader)
			}
			if !reflect.DeepEqual(baseURLs, want.BaseURLs) {
				t.Errorf("base URLs %v, want %v", baseURLs, want.BaseURLs)
			}
		})
	}
}
