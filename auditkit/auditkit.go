// Package auditkit is the Go side of the Redacto audit log kit: it defines and signs
// audit events exactly as the Python kit (redacto_audit_log_kit) does, writes them
// to every configured store (Loki, audit-server) and reads them back as one page
// shape whichever store is read. The golden cases in testdata/golden are replayed
// by both kits, so the two cannot drift apart.
package auditkit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Sentinel errors, named after the Python kit's exceptions. Check them with errors.Is.
var (
	ErrConfiguration   = errors.New("auditkit: configuration error")
	ErrConnection      = errors.New("auditkit: connection error")
	ErrExternalService = errors.New("auditkit: external service error")
	ErrInvalidData     = errors.New("auditkit: invalid data")
	ErrEventProcessing = errors.New("auditkit: event processing error")
)

// Store is one audit backend. Implementations live in the loki and auditserver
// packages; factory builds them from env.
type Store interface {
	Name() string
	Report(ctx context.Context, event DefinedEvent) (Result, error)
	Events(ctx context.Context, query Query) (json.RawMessage, error)
	Page(ctx context.Context, query Query) (Page, error)
}

// Result is a store's answer to an accepted push.
type Result struct {
	Store      string
	StatusCode int
}

// StoreError is a store's rejection or an unreachable store. It wraps
// ErrExternalService or ErrConnection.
type StoreError struct {
	Store      string
	StatusCode int
	// Permanent is true when retrying cannot help: a bad request or a config error.
	Permanent bool
	Body      string
	Hint      string
	Err       error
	// Cause is the transport error behind an ErrConnection, e.g. context.Canceled,
	// kept for errors.Is; its message is not used, because it can carry the URL.
	Cause error
}

func (e *StoreError) Error() string {
	var b strings.Builder
	b.WriteString(e.Err.Error())
	fmt.Fprintf(&b, ": %s", e.Store)
	if e.StatusCode != 0 {
		fmt.Fprintf(&b, " returned %d", e.StatusCode)
	}
	if e.Body != "" {
		fmt.Fprintf(&b, ": %s", e.Body)
	}
	if e.Hint != "" {
		fmt.Fprintf(&b, " (%s)", e.Hint)
	}
	return b.String()
}

func (e *StoreError) Unwrap() []error {
	if e.Cause == nil {
		return []error{e.Err}
	}
	return []error{e.Err, e.Cause}
}

// ReportError is returned when more than one store failed. Errors holds every
// failure, retryable ones first, so errors.As finds a retryable one first.
type ReportError struct {
	Errors []error
}

func (e *ReportError) Error() string {
	parts := make([]string, len(e.Errors))
	for i, err := range e.Errors {
		parts[i] = err.Error()
	}
	return strings.Join(parts, "; also failed: ")
}

func (e *ReportError) Unwrap() []error { return e.Errors }

// IsRetryable reports whether err, or any store error inside it, is worth retrying:
// an unreachable store or a rejection that is not permanent.
func IsRetryable(err error) bool {
	var report *ReportError
	if errors.As(err, &report) {
		for _, e := range report.Errors {
			if IsRetryable(e) {
				return true
			}
		}
		return false
	}
	var store *StoreError
	if errors.As(err, &store) {
		return errors.Is(store.Err, ErrConnection) || !store.Permanent
	}
	return false
}
