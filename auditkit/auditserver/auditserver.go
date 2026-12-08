// Package auditserver is the audit-server store, as the Python kit's
// AuditServerAdapter. audit-server serves Loki's API under its /audit base path;
// the base URL carries the service's client credentials as userinfo, e.g.
// http://<client-id>:<client-secret>@audit-server:8080/audit, sent as HTTP Basic auth.
package auditserver

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/redactolabs/redacto_audit_log_kit/auditkit"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/internal/lokiproto"
)

type Config struct {
	BaseURL    string
	HTTPClient *http.Client
}

var _ auditkit.Store = (*Store)(nil)

type Store struct {
	*lokiproto.Client
}

// New refuses a base URL without client credentials, without echoing the URL.
func New(cfg Config) (*Store, error) {
	client, err := lokiproto.New(lokiproto.Config{
		Name:       auditkit.StoreAuditServer,
		BaseURLEnv: auditkit.EnvAuditServerBaseURL,
		BaseURL:    cfg.BaseURL,
		HTTPClient: cfg.HTTPClient,
		Hints: map[int]string{
			http.StatusUnauthorized: "the credentials in " + auditkit.EnvAuditServerBaseURL + " were rejected",
			http.StatusForbidden:    "this client may not use this service_name; add it to its AUDIT_CLIENTS entry",
		},
		// Rejected credentials are a deploy fix, not a bad event: retry until they are fixed.
		RetryableClientErrors: []int{http.StatusUnauthorized, http.StatusForbidden},
	})
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(client.BaseURL())
	if err != nil || u.User == nil || u.User.Username() == "" {
		return nil, errNoCredentials()
	}
	if secret, ok := u.User.Password(); !ok || strings.TrimSpace(secret) == "" {
		return nil, errNoCredentials()
	}
	return &Store{Client: client}, nil
}

func errNoCredentials() error {
	return fmt.Errorf("%w: %s must carry the client credentials, http://<client-id>:<client-secret>@<host>/audit",
		auditkit.ErrConfiguration, auditkit.EnvAuditServerBaseURL)
}
