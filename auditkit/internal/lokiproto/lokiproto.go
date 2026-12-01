// Package lokiproto is the client for Loki's push and query_range API, which both
// Loki and audit-server serve. The loki and auditserver packages configure it with
// what differs between the two, as the Python kit's LokiProtocolAdapter is
// subclassed by GrafanaLokiAdapter and AuditServerAdapter.
package lokiproto

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/redactolabs/redacto_audit_log_kit/auditkit"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/internal/logql"
	"github.com/redactolabs/redacto_audit_log_kit/auditkit/signing"
)

const (
	pushPath  = "/loki/api/v1/push"
	queryPath = "/loki/api/v1/query_range"
	bodyLimit = 512
)

var permanentStatuses = map[int]bool{400: true, 401: true, 403: true, 413: true, 415: true}

type Config struct {
	// Name is the store's name in AUDIT_LOG_BACKEND and AUDIT_LOG_READ_FROM.
	Name string
	// BaseURLEnv names the env var the base URL comes from, for error messages.
	BaseURLEnv string
	BaseURL    string
	// HTTPClient defaults to http.DefaultClient; the push and query timeouts are
	// applied per request.
	HTTPClient *http.Client
	// MetadataEscaped reports whether the store returns this event's metadata
	// still JSON-escaped. Nil means never.
	MetadataEscaped func(timestampNS int64) bool
	// Hints are appended to a rejection with that status, to say what to fix.
	Hints map[int]string
}

type Client struct {
	cfg     Config
	baseURL string
}

// New checks the base URL and drops trailing slashes from it.
func New(cfg Config) (*Client, error) {
	if cfg.BaseURL == "" {
		return nil, fmt.Errorf("%w: %s is not set", auditkit.ErrConfiguration, cfg.BaseURLEnv)
	}
	base := strings.TrimRight(cfg.BaseURL, "/")
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("%w: %s must be an http(s) URL", auditkit.ErrConfiguration, cfg.BaseURLEnv)
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = http.DefaultClient
	}
	return &Client{cfg: cfg, baseURL: base}, nil
}

func (c *Client) Name() string { return c.cfg.Name }

// BaseURL is the base URL in use, credentials included.
func (c *Client) BaseURL() string { return c.baseURL }

// URL returns the URL for path under the base URL.
func (c *Client) URL(path string) string { return c.baseURL + path }

func (c *Client) Report(ctx context.Context, event auditkit.DefinedEvent) (auditkit.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, auditkit.PushTimeout)
	defer cancel()

	payload, err := json.Marshal(map[string]any{
		"streams": []any{map[string]any{
			"stream": event.Labels,
			"values": [][]any{{strconv.FormatInt(event.Timestamp, 10), event.Body, event.StructuredMetadata}},
		}},
	})
	if err != nil {
		return auditkit.Result{}, fmt.Errorf("%w: marshal push: %w", auditkit.ErrInvalidData, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL(pushPath), bytes.NewReader(payload))
	if err != nil {
		return auditkit.Result{}, fmt.Errorf("%w: new push request: %w", auditkit.ErrEventProcessing, err)
	}
	req.Header.Set("Content-Type", "application/json")
	status, _, err := c.do(req, http.StatusOK, http.StatusNoContent)
	if err != nil {
		return auditkit.Result{}, err
	}
	return auditkit.Result{Store: c.cfg.Name, StatusCode: status}, nil
}

// Events returns the store's raw query_range JSON for q.
func (c *Client) Events(ctx context.Context, q auditkit.Query) (json.RawMessage, error) {
	if err := q.Validate(); err != nil {
		return nil, err
	}
	return c.events(ctx, q, limitOf(q))
}

func (c *Client) events(ctx context.Context, q auditkit.Query, limit int) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, auditkit.QueryTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL(queryPath)+"?"+logql.Params(q, limit).Encode(), nil)
	if err != nil {
		return nil, fmt.Errorf("%w: new query request: %w", auditkit.ErrEventProcessing, err)
	}
	req.Header.Set("Accept", "application/json")
	_, body, err := c.do(req, http.StatusOK)
	if err != nil {
		return nil, err
	}
	if !json.Valid(body) {
		return nil, fmt.Errorf("%w: %s returned a body that is not JSON", auditkit.ErrEventProcessing, c.cfg.Name)
	}
	return body, nil
}

type queryResponse struct {
	Data struct {
		Result []struct {
			Stream map[string]string   `json:"stream"`
			Values [][]json.RawMessage `json:"values"`
		} `json:"result"`
	} `json:"data"`
}

// Page returns up to q.Limit events, newest first, as the Python kit's get_page:
// it asks for one more than it returns to know whether another page follows.
func (c *Client) Page(ctx context.Context, q auditkit.Query) (auditkit.Page, error) {
	if err := q.Validate(); err != nil {
		return auditkit.Page{}, err
	}
	limit := limitOf(q)
	if q.PageToken != "" {
		end, err := strconv.ParseInt(q.PageToken, 10, 64)
		if err != nil {
			return auditkit.Page{}, fmt.Errorf("%w: page_token was not issued by get_page", auditkit.ErrInvalidData)
		}
		if end <= 0 {
			// Nothing is older than the epoch; an End of 0 would mean "unset".
			return auditkit.Page{Events: []auditkit.Record{}}, nil
		}
		q.End = end
	}
	raw, err := c.events(ctx, q, limit+1)
	if err != nil {
		return auditkit.Page{}, err
	}
	var response queryResponse
	if err := json.Unmarshal(raw, &response); err != nil {
		return auditkit.Page{}, fmt.Errorf("%w: decode %s response: %w", auditkit.ErrEventProcessing, c.cfg.Name, err)
	}
	return c.page(response, limit)
}

func (c *Client) page(response queryResponse, limit int) (auditkit.Page, error) {
	labels := slices.Concat(auditkit.LabelFields, auditkit.OptionalLabelFields)
	records := []auditkit.Record{}
	for _, stream := range response.Data.Result {
		unescaped := make(map[string]string, len(stream.Stream))
		for k, v := range stream.Stream {
			if slices.Contains(labels, k) {
				unescaped[k] = v
			} else {
				unescaped[k] = unescape(v)
			}
		}
		for _, value := range stream.Values {
			record, err := c.record(value, stream.Stream, unescaped)
			if err != nil {
				return auditkit.Page{}, err
			}
			records = append(records, record)
		}
	}
	sort.SliceStable(records, func(i, j int) bool {
		a, b := records[i], records[j]
		if a.Timestamp != b.Timestamp {
			return a.Timestamp > b.Timestamp
		}
		return tieKey(a) > tieKey(b)
	})
	page := auditkit.Page{Events: records}
	if len(records) > limit {
		page.Events = records[:limit]
		page.NextPageToken = auditkit.String(strconv.FormatInt(records[limit-1].Timestamp, 10))
	}
	return page, nil
}

func (c *Client) record(value []json.RawMessage, raw, unescaped map[string]string) (auditkit.Record, error) {
	var ts, message string
	if len(value) < 2 || json.Unmarshal(value[0], &ts) != nil || json.Unmarshal(value[1], &message) != nil {
		return auditkit.Record{}, fmt.Errorf("%w: %s returned a malformed value", auditkit.ErrEventProcessing, c.cfg.Name)
	}
	timestamp, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return auditkit.Record{}, fmt.Errorf("%w: %s returned a malformed timestamp", auditkit.ErrEventProcessing, c.cfg.Name)
	}
	fields := raw
	if c.cfg.MetadataEscaped != nil && c.cfg.MetadataEscaped(timestamp) {
		fields = unescaped
	}
	record := auditkit.Record{Timestamp: timestamp, Message: message, Metadata: map[string]string{}, Attributes: map[string]string{}}
	for k, v := range fields {
		if name, ok := strings.CutPrefix(k, auditkit.AttributePrefix); ok {
			record.Attributes[name] = v
		} else {
			record.Metadata[k] = v
		}
	}
	return record, nil
}

func tieKey(r auditkit.Record) string {
	if signature, ok := r.Metadata[signing.SignatureKey]; ok {
		return signature
	}
	return r.Message
}

// unescape undoes Loki's JSON escaping of a metadata value; a value that does not
// decode is kept as it is.
func unescape(value string) string {
	if !strings.Contains(value, `\`) {
		return value
	}
	var decoded string
	if err := json.Unmarshal([]byte(`"`+value+`"`), &decoded); err != nil {
		return value
	}
	return decoded
}

func limitOf(q auditkit.Query) int {
	if q.Limit == 0 {
		return auditkit.DefaultLimit
	}
	return q.Limit
}

func (c *Client) do(req *http.Request, ok ...int) (int, []byte, error) {
	resp, err := c.cfg.HTTPClient.Do(req) //nolint:gosec // the URL is the store the operator configured, never request input.
	if err != nil {
		return 0, nil, c.connectionError(err)
	}
	defer func() { _ = resp.Body.Close() }()
	for _, status := range ok {
		if resp.StatusCode == status {
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				return 0, nil, c.connectionError(err)
			}
			return resp.StatusCode, body, nil
		}
	}
	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, bodyLimit))
	// Read the rest so the connection can be reused.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	return 0, nil, &auditkit.StoreError{
		Store:      c.cfg.Name,
		StatusCode: resp.StatusCode,
		Permanent:  permanentStatuses[resp.StatusCode],
		Body:       strings.TrimSpace(string(snippet)),
		Hint:       c.cfg.Hints[resp.StatusCode],
		Err:        auditkit.ErrExternalService,
	}
}

// connectionError keeps a transport error's message without the URL, which carries
// audit-server's client secret, and its cause for errors.Is.
func (c *Client) connectionError(err error) *auditkit.StoreError {
	cause, body := err, err.Error()
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		cause, body = urlErr.Err, urlErr.Op+": "+urlErr.Err.Error()
	}
	return &auditkit.StoreError{Store: c.cfg.Name, Body: body, Err: auditkit.ErrConnection, Cause: cause}
}
