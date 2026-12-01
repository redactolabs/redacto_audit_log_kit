// Package loki is the Grafana Loki store, as the Python kit's GrafanaLokiAdapter.
package loki

import (
	"net/http"

	"github.com/redactolabs/redacto_audit_log_kit/auditkit"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/internal/lokiproto"
)

type Config struct {
	BaseURL string
	// MetadataEscapedBeforeNS is LOKI_METADATA_ESCAPED_BEFORE_NS: Loki below 3.6
	// returns structured metadata JSON-escaped, so events stored before this Unix
	// nanosecond are un-escaped on read. Zero un-escapes every event.
	MetadataEscapedBeforeNS int64
	HTTPClient              *http.Client
}

type Store struct {
	*lokiproto.Client
}

var _ auditkit.Store = (*Store)(nil)

func New(cfg Config) (*Store, error) {
	cutover := cfg.MetadataEscapedBeforeNS
	client, err := lokiproto.New(lokiproto.Config{
		Name:       auditkit.StoreLoki,
		BaseURLEnv: auditkit.EnvLokiBaseURL,
		BaseURL:    cfg.BaseURL,
		HTTPClient: cfg.HTTPClient,
		MetadataEscaped: func(timestampNS int64) bool {
			return cutover == 0 || timestampNS < cutover
		},
	})
	if err != nil {
		return nil, err
	}
	return &Store{Client: client}, nil
}
