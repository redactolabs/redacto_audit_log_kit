// Package factory builds an auditkit.Client from env, as the Python kit's
// factory.py: AUDIT_LOG_BACKEND picks the stores written and AUDIT_LOG_READ_FROM
// the one read. A bad value fails here, at startup, instead of on every event.
package factory

import (
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/redactolabs/redacto_audit_log_kit/auditkit"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/auditserver"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/loki"
)

type Config struct {
	// Backend is "loki" (the default when empty), "dual" (Loki, then audit-server)
	// or "audit_server".
	Backend string
	// ReadFrom is "loki" or "audit_server". Empty reads from Loki while it is
	// written, because only Loki holds the events from before audit-server.
	ReadFrom                    string
	LokiBaseURL                 string
	LokiMetadataEscapedBeforeNS int64
	AuditServerBaseURL          string
	SigningKey                  string
	HTTPClient                  *http.Client
	// Logger gets the warning New logs when AuditServerBaseURL is set but Backend
	// does not write audit-server; nil means slog.Default().
	Logger *slog.Logger
}

func FromEnv() (*auditkit.Client, error) {
	cfg, err := ConfigFromEnv(os.LookupEnv)
	if err != nil {
		return nil, err
	}
	return New(cfg)
}

// ConfigFromEnv reads the kit's env vars through lookup, which reports whether a
// variable is set, as os.LookupEnv does. AUDIT_LOG_BACKEND set but blank fails, as
// in the Python kit; unset means loki.
func ConfigFromEnv(lookup func(string) (string, bool)) (Config, error) {
	if backend, set := lookup(auditkit.EnvBackend); set && strings.TrimSpace(backend) == "" {
		return Config{}, fmt.Errorf("%w: %s=%q is not one of %s, %s, %s", auditkit.ErrConfiguration,
			auditkit.EnvBackend, backend, auditkit.StoreLoki, auditkit.BackendDual, auditkit.StoreAuditServer)
	}
	cfg := Config{
		Backend:            getenv(lookup, auditkit.EnvBackend),
		ReadFrom:           getenv(lookup, auditkit.EnvReadFrom),
		LokiBaseURL:        getenv(lookup, auditkit.EnvLokiBaseURL),
		AuditServerBaseURL: getenv(lookup, auditkit.EnvAuditServerBaseURL),
		SigningKey:         getenv(lookup, auditkit.EnvSigningKey),
	}
	if cutover := strings.TrimSpace(getenv(lookup, auditkit.EnvLokiMetadataEscapedBeforeNS)); cutover != "" {
		ns, err := strconv.ParseInt(cutover, 10, 64)
		if err != nil || ns <= 0 {
			return Config{}, fmt.Errorf("%w: %s must be Unix nanoseconds", auditkit.ErrConfiguration, auditkit.EnvLokiMetadataEscapedBeforeNS)
		}
		cfg.LokiMetadataEscapedBeforeNS = ns
	}
	return cfg, nil
}

// New builds the stores cfg names, in write order, and the client over them.
func New(cfg Config) (*auditkit.Client, error) {
	if cfg.SigningKey == "" {
		return nil, fmt.Errorf("%w: %s is required", auditkit.ErrConfiguration, auditkit.EnvSigningKey)
	}
	backend := normalize(cfg.Backend, auditkit.StoreLoki)
	var names []string
	switch backend {
	case auditkit.StoreLoki:
		names = []string{auditkit.StoreLoki}
	case auditkit.BackendDual:
		names = []string{auditkit.StoreLoki, auditkit.StoreAuditServer}
	case auditkit.StoreAuditServer:
		names = []string{auditkit.StoreAuditServer}
	default:
		return nil, fmt.Errorf("%w: %s=%q is not one of %s, %s, %s", auditkit.ErrConfiguration, auditkit.EnvBackend,
			backend, auditkit.StoreLoki, auditkit.BackendDual, auditkit.StoreAuditServer)
	}
	if cfg.AuditServerBaseURL != "" && !slices.Contains(names, auditkit.StoreAuditServer) {
		warnAuditServerURLIgnored(cfg.Logger, backend)
	}

	stores := make([]auditkit.Store, 0, len(names))
	for _, name := range names {
		store, err := build(name, cfg)
		if err != nil {
			return nil, err
		}
		stores = append(stores, store)
	}
	reader, err := readerOf(stores, normalize(cfg.ReadFrom, ""))
	if err != nil {
		return nil, err
	}
	return auditkit.NewClient(stores, reader, cfg.SigningKey)
}

func build(name string, cfg Config) (auditkit.Store, error) {
	if name == auditkit.StoreLoki {
		return loki.New(loki.Config{
			BaseURL:                 cfg.LokiBaseURL,
			MetadataEscapedBeforeNS: cfg.LokiMetadataEscapedBeforeNS,
			HTTPClient:              cfg.HTTPClient,
		})
	}
	return auditserver.New(auditserver.Config{BaseURL: cfg.AuditServerBaseURL, HTTPClient: cfg.HTTPClient})
}

func readerOf(stores []auditkit.Store, readFrom string) (auditkit.Store, error) {
	if readFrom == "" {
		for _, s := range stores {
			if s.Name() == auditkit.StoreLoki {
				return s, nil
			}
		}
		return stores[0], nil
	}
	for _, s := range stores {
		if s.Name() == readFrom {
			return s, nil
		}
	}
	return nil, fmt.Errorf("%w: %s=%q names no store %s writes", auditkit.ErrConfiguration, auditkit.EnvReadFrom, readFrom, auditkit.EnvBackend)
}

func normalize(value, fallback string) string {
	if v := strings.ToLower(strings.TrimSpace(value)); v != "" {
		return v
	}
	return fallback
}

// warnAuditServerURLIgnored warns rather than fails: rolling back to loki must not
// need a second env change.
func warnAuditServerURLIgnored(logger *slog.Logger, backend string) {
	if logger == nil {
		logger = slog.Default()
	}
	logger.Warn("audit_server_base_url_ignored", slog.String(auditkit.EnvBackend, backend),
		slog.String("fix", "set "+auditkit.EnvBackend+"="+auditkit.BackendDual+" to write to audit-server"))
}

func getenv(lookup func(string) (string, bool), name string) string {
	value, _ := lookup(name)
	return value
}
