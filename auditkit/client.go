package auditkit

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
)

// Client writes every event to each of its stores and reads from one of them, as
// redacto_audit_log_kit.client.AuditClient does. factory builds one from env.
//
// With more than one store (dual write) the event is defined once, so every store
// gets the same timestamp and signature, and is sent to each store even when
// another fails. If any failed, the error is returned so the caller retries; each
// store drops the repeat.
type Client struct {
	stores     []Store
	reader     Store
	signingKey string
}

// NewClient writes to stores, in order, and reads from the store with reader's
// name, which must be one of them. Stores are matched by name, not compared, so a
// store need not be a comparable type.
func NewClient(stores []Store, reader Store, signingKey string) (*Client, error) {
	if len(stores) == 0 {
		return nil, fmt.Errorf("%w: at least one store is required", ErrConfiguration)
	}
	i := -1
	if reader != nil {
		i = slices.IndexFunc(stores, func(s Store) bool { return s.Name() == reader.Name() })
	}
	if i < 0 {
		return nil, fmt.Errorf("%w: the reader must be one of the stores written", ErrConfiguration)
	}
	if signingKey == "" {
		return nil, fmt.Errorf("%w: %s is required", ErrConfiguration, EnvSigningKey)
	}
	return &Client{stores: stores, reader: stores[i], signingKey: signingKey}, nil
}

func (c *Client) Stores() []Store { return slices.Clone(c.stores) }

func (c *Client) Reader() Store { return c.reader }

func (c *Client) Define(event Event) (DefinedEvent, error) {
	return Define(event, c.signingKey)
}

// Report sends the event to every store. When stores fail, a retryable failure is
// returned ahead of a permanent one, so a caller that skips permanent errors still
// retries the store that can take the event. More than one failure comes back as
// a *ReportError.
func (c *Client) Report(ctx context.Context, event DefinedEvent) ([]Result, error) {
	var results []Result
	var errs []error
	for _, store := range c.stores {
		result, err := store.Report(ctx, event)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		results = append(results, result)
	}
	switch len(errs) {
	case 0:
		return results, nil
	case 1:
		return results, errs[0]
	}
	sort.SliceStable(errs, func(i, j int) bool { return IsRetryable(errs[i]) && !IsRetryable(errs[j]) })
	return results, &ReportError{Errors: errs}
}

func (c *Client) Log(ctx context.Context, event Event) ([]Result, error) {
	defined, err := c.Define(event)
	if err != nil {
		return nil, err
	}
	return c.Report(ctx, defined)
}

func (c *Client) Events(ctx context.Context, query Query) (json.RawMessage, error) {
	return c.reader.Events(ctx, query)
}

func (c *Client) Page(ctx context.Context, query Query) (Page, error) {
	return c.reader.Page(ctx, query)
}
