package auditkit

import "time"

const (
	// PushTimeout matches the Go ledger's Loki client and audit-server's write timeout.
	PushTimeout = 10 * time.Second
	// QueryTimeout matches Loki's default 30s HTTP write timeout.
	QueryTimeout = 30 * time.Second
)

const (
	EnvSigningKey                  = "AUDIT_LOG_SIGNING_KEY"
	EnvLokiBaseURL                 = "LOKI_BASE_URL"
	EnvAuditServerBaseURL          = "AUDIT_SERVER_BASE_URL"
	EnvLokiMetadataEscapedBeforeNS = "LOKI_METADATA_ESCAPED_BEFORE_NS"
	EnvBackend                     = "AUDIT_LOG_BACKEND"
	EnvReadFrom                    = "AUDIT_LOG_READ_FROM"
)

const (
	StoreLoki        = "loki"
	StoreAuditServer = "audit_server"
	BackendDual      = "dual"
)
