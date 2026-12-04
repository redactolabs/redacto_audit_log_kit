# auditkit: Go Audit Log Kit Design Document

**Date:** 2026-11-26
**Scope:** Design of `github.com/redactolabs/redacto_audit_log_kit/auditkit`, the Go side of the Redacto audit log kit, laid out to the `redacto-go` conventions.

---

## 1. Purpose

Every Redacto service writes audit events through this kit, whatever language it is written in, so the kit is the one place that knows the event contract and the stores. Python services use `redacto_audit_log_kit`; Go services (the consent ledger first) use `auditkit`. Both:

- define and sign an event the same way, byte for byte;
- write it to every configured store (Loki, audit-server), even when one fails;
- read it back as one page shape whichever store is read.

**Parity rule:** the Python kit is the reference. `auditkit/testdata/golden` holds cases whose expected output the Python kit produced; `redacto_audit_log_kit/tests/test_golden.py` and the Go tests replay all of them, so a change on either side that the other does not share fails CI.

---

## 2. Module Structure

```
redacto_audit_log_kit/                  # repo root: the Python package stays here, so service pins keep working
├── redacto_audit_log_kit/              # Python kit (reference)
│   └── tests/test_golden.py            # writes and replays the golden cases
└── auditkit/                           # go.mod: github.com/redactolabs/redacto_audit_log_kit/auditkit (stdlib only)
    ├── auditkit.go                     # Store interface, sentinel errors, StoreError, ReportError
    ├── event.go                        # Event, LogCategory, ActorType, Validate
    ├── attributes.go                   # BuildAttributes, AttributeKey, AttributeValue
    ├── eventid.go                      # NewEventID (UUIDv7), DeriveEventID (UUIDv5)
    ├── define.go                       # Define, DefinedEvent, Verify
    ├── query.go                        # Query, Page, Record
    ├── client.go                       # Client: Log, Define, Report, Events, Page
    ├── constants.go                    # env names, store names, timeouts
    ├── signing/                        # canonical JSON + HMAC-SHA256
    ├── loki/                           # Grafana Loki store
    ├── auditserver/                    # audit-server store
    ├── factory/                        # Client from env
    ├── internal/lokiproto/             # push / query_range / page client both stores share
    ├── internal/logql/                 # LogQL query and query_range params, label and filter fields
    ├── internal/unixtime/              # the seconds-or-nanoseconds rule for event and query times
    ├── internal/pyjson/                # CPython-compatible json.dumps / str
    ├── internal/golden/                # golden case loader for the tests
    └── testdata/golden/*.json          # shared with the Python tests
```

| Python module | Go package |
|---|---|
| `schema.py` | `auditkit` (`event.go`, `query.go`, `eventid.go`) |
| `attributes.py` | `auditkit` (`attributes.go`) |
| `events.py` | `auditkit` (`define.go`) |
| `exceptions.py` | `auditkit` (`auditkit.go`) |
| `client.py` | `auditkit` (`client.go`) |
| `constants.py` | `auditkit` (`constants.go`) |
| `signing.py` | `signing` |
| `core.py` (`AuditAdapter`) | `auditkit.Store` |
| `core.py` (`LokiProtocolAdapter`) | `internal/lokiproto` |
| `adapter.py` (`GrafanaLokiAdapter`) | `loki` |
| `adapter.py` (`AuditServerAdapter`) | `auditserver` |
| `factory.py` | `factory` |
| `helpers.py` | `internal/logql`, `internal/pyjson` |

The root package holds the interface, types and errors, and implementations live in subpackages, as `secrets` and `secrets/aws` do in `redacto-go`. Wiring from env lives in `factory` so the root package never imports a store (decision 4 in `redacto-go`).

### 2.1 Versioning

The Go module releases independently of the Python package: Python tags stay `vX.Y.Z`; Go tags are `auditkit/vX.Y.Z`, the form Go requires for a module in a subdirectory. Both follow `v0.x.y` until a production service depends on the API and it has been stable for 2-3 releases.

---

## 3. Package Specifications

### 3.1 `auditkit`

```go
type Store interface {
    Name() string
    Report(ctx context.Context, event DefinedEvent) (Result, error)
    Events(ctx context.Context, query Query) (json.RawMessage, error)
    Page(ctx context.Context, query Query) (Page, error)
}

func Define(event Event, signingKey string) (DefinedEvent, error)
func NewClient(stores []Store, reader Store, signingKey string) (*Client, error)
func (c *Client) Log(ctx context.Context, event Event) ([]Result, error)
func (c *Client) Page(ctx context.Context, query Query) (Page, error)
```

- `Event` fields are pointers: nil is Python's `None` (a nil label is sent as `null`, a nil metadata field is left out) and `""` is sent as `""`. `auditkit.String` makes a pointer.
- `Client.Report` writes every store in order. More than one failure comes back as `*ReportError`, retryable failures first, so `errors.As` finds a retryable one first and `IsRetryable` is true while any store can still take the event.
- `NewClient` picks the reader by name from the stores it writes, so a store need not be a comparable type.
- `Page` returns up to `Limit` events newest first, ties ordered by `event_signature`, with attributes split out and Loki's escaping undone. `NextPageToken` is opaque: pass it back as `Query.PageToken`, never parse it. It is the timestamp the next page ends before or, when a page ends inside a run of events sharing one timestamp, that timestamp and short IDs of the events at it already returned, so the next page reads the timestamp again and skips only those. `Direction` applies to `Events` only; `Page` rejects `"forward"`.

### 3.2 Errors

```go
var (
    ErrConfiguration, ErrConnection, ErrExternalService, ErrInvalidData, ErrEventProcessing error
)

type StoreError struct {
    Store      string
    StatusCode int
    Permanent  bool   // retrying cannot help: any 4xx but 429, and audit-server's 401 and 403
    Body       string // the store's reply, at most 512 bytes
    Hint       string // what to fix, for audit-server's 401 and 403
    Err        error  // ErrExternalService or ErrConnection
}
```

5xx and 429 are the store's trouble and retried. audit-server's 401 and 403 are retried too: rejected credentials are a deploy fix, not a bad event, as the ledger treats them today. Names follow the Python kit's exceptions. Check the kind with `errors.Is` and the details with `errors.As`. No error carries a store URL, so audit-server's client secret never reaches a log.

### 3.3 `loki`, `auditserver`, `factory`

| Package | Config | Checks at construction |
|---|---|---|
| `loki` | `BaseURL`, `MetadataEscapedBeforeNS`, `HTTPClient` | http(s) URL; trailing `/` dropped |
| `auditserver` | `BaseURL` with `<client-id>:<client-secret>@`, `HTTPClient` | as `loki`, plus client credentials present |
| `factory` | `Backend`, `ReadFrom`, URLs, `SigningKey`, cutover, `Logger` | backend and read store known, reader is written; logs `audit_server_base_url_ignored` when `AuditServerBaseURL` is set but `Backend` does not write audit-server |

`factory.FromEnv()` reads `AUDIT_LOG_BACKEND`, `AUDIT_LOG_READ_FROM`, `LOKI_BASE_URL`, `AUDIT_SERVER_BASE_URL`, `AUDIT_LOG_SIGNING_KEY` and `LOKI_METADATA_ESCAPED_BEFORE_NS`, the same variables as the Python kit.

---

## 4. Dependencies

| Package | External dependencies |
|---|---|
| all | None (stdlib only) |

UUIDv5 and UUIDv7 are a few lines each, as in the Python kit, so the module needs no `google/uuid`.

---

## 5. Testing Strategy

| Layer | What | How |
|---|---|---|
| Golden | signing, event definition, event IDs, attributes, LogQL, paging, error classification, env | Python writes `testdata/golden`; pytest and `go test` replay it |
| Unit | dual write, error order, request shape, Basic auth, secret redaction, startup checks | `httptest` fakes and in-memory stores, `-race -short` |
| Integration | write then page through real stores | `AUDITKIT_TEST_LOKI_URL` (and `AUDITKIT_TEST_AUDIT_SERVER_URL`); CI runs Loki as a service container |

CI fails below 80% coverage. After a deliberate behaviour change, `make golden` rewrites the golden files from the Python kit, and the Go side must then match them.

---

## 6. What stays in each service

| Concern | Why not shared |
|---|---|
| Outbox, relay, retry policy and dead-lettering (consent ledger) | Delivery guarantees differ per service; the kit reports `Permanent` and the caller decides |
| Domain action catalogs and event builders | Business logic |
| Required-field rules beyond the kit's validators | Service contract |
| HTTP API mapping of `Page` to a service's response schema | Per service |

---

## 7. Moving the consent ledger onto this kit

The ledger's own Loki client (`ledger/internal/audit/loki.go`) differs from the kit in ways that change signatures, so the switch needs these, or re-pushed outbox rows get new signatures and audit-server stores them twice:

| Ledger today | Kit | What the ledger does when it switches |
|---|---|---|
| Signs a missing `workspace_uuid` or `kb_id` as the string `"null"` | Signs a nil label as JSON `null` | Pass `auditkit.String("null")` for those labels. A verifier of stored ledger events has to accept both forms. |
| Always sends `actor_uuid`, `resource_name` and `resource_uuid`, even as `""` | Leaves out a nil metadata field | Pass `auditkit.String("")` for them. |
| Refuses a signing key under 32 bytes | No minimum (decision 7) | Keep its own check. |
| Signs at relay time | `Define` stamps a zero `CreatedNS` with the current time | Call `Define` in the relay with `CreatedNS` taken from the outbox row, so a retry carries the same signature. |
| Writes audit-server whenever `AUDIT_SERVER_BASE_URL` is set | Writes it only with `AUDIT_LOG_BACKEND=dual` (or `audit_server`) | Set `AUDIT_LOG_BACKEND=dual`; otherwise the kit logs `audit_server_base_url_ignored` and writes Loki only. |
| Retries 5xx, 429 and audit-server's 401/403; parks every other rejection | The same (decision 8) | Use `StoreError.Permanent` or `auditkit.IsRetryable` as they are. |

---

## 8. Deliberate differences from the Python kit

| Area | Python | Go | Why |
|---|---|---|---|
| Unset query fields | `None` | `""`; `Limit` 0 is the default; `Start`/`End` 0 are unset | Go zero values |
| `LOKI_BASE_URL` with the `loki` backend | checked on each call | required at construction | fail at startup, as the kit does for audit-server |
| `LOKI_METADATA_ESCAPED_BEFORE_NS` | parsed on read | must be a positive integer at startup | same |
| Push JSON layout | `requests` encoding | `encoding/json` | both stores decode the JSON; audit-server dedupes on its own encoding of the decoded event, so the layout does not matter |
| Store reply in errors | full text | first 512 bytes | bounded logs |
| `created`, `start` or `end` in seconds above ~9.2e9 | sent as is; the store rejects it | `ErrInvalidData` before any call | it would overflow int64 nanoseconds |
| `CreatedNS` 0 | stamped as the epoch (seconds rule) | stamped now | Go zero value means unset |

---

## 9. Decisions Log

| # | Decision | Rationale |
|---|---|---|
| 1 | Go module in `auditkit/`, Python package left at the root | Services' Python pins keep working; `auditkit` is the module, folder and package name, as `redacto-go`'s modules are |
| 2 | Python kit is the reference; shared golden cases | The two kits cannot drift without CI failing |
| 3 | stdlib only | Smallest dependency tree for every service that imports it |
| 4 | Interface and errors in the root, stores in subpackages, wiring in `factory` | `redacto-go` decision 4: no import cycles, direct store import still possible |
| 5 | Sentinel errors plus `StoreError` | `redacto-go` decision 10: same mental model as the Python exceptions |
| 6 | Retryable failures first in `ReportError` | A caller that skips permanent errors still retries a store that can take the event |
| 7 | No minimum signing key length in the kit | Same as Python; a service may enforce its own (the ledger requires 32 bytes) |
| 8 | 5xx and 429 retryable, audit-server's 401 and 403 retryable, every other 4xx permanent | The ledger's rule: rejected credentials are a deploy fix, while a bad event never succeeds on retry |
| 9 | A page that ends inside a run of events sharing a timestamp hands back tie IDs in its token | query_range's `end` is exclusive, so a bare timestamp token lost the rest of the run; a bare timestamp is still issued, and still accepted, at any other page end |
| 10 | `AUDIT_SERVER_BASE_URL` with a backend that does not write audit-server warns, it does not fail | Rolling back to `loki` stays a single env change |
