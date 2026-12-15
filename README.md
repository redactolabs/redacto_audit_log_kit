# Redacto Audit Log Kit

![Redacto](https://img.shields.io/badge/Redacto-Audit%20Log%20Kit-blue)
[![Python](https://img.shields.io/badge/python-3.12-blue.svg)](https://www.python.org/downloads/release/python-312/)
[![Django](https://img.shields.io/badge/django-4.2%2B-green.svg)](https://www.djangoproject.com/)

A unified audit logging solution for all Redacto services. This package provides a standardized approach to record, store, and query audit logs across the entire Redacto ecosystem.

## 🚀 Features

- Standardized audit event schema across services
- Configurable adapters for different audit log backends
- Comprehensive search query generation
- Django integration
- Unified interface for logging and retrieving audit events

## 📦 Installation

### Installing from Private GitHub Repository

1. **Add to your project's `pyproject.toml`**:

<!-- x-release-please-start-version -->
```toml
[tool.poetry.dependencies]
# Your other dependencies
redacto-audit-log-kit = {git = "git@github.com:redactolabs/redacto_audit_log_kit.git", tag = "v0.4.0"}
```
<!-- x-release-please-end -->

Always pin a release tag. With no tag (or `branch = "main"`), `poetry.lock` still freezes whatever commit was current at lock time, so the service silently stays on that commit until someone re-locks.

2. **Configure SSH for GitHub access**:

Follow the guide at [Setting up SSH keys with GitHub](https://leangaurav.medium.com/setup-ssh-key-with-git-github-clone-private-repo-using-ssh-d983ab7bb956) to set up SSH authentication.

3. **Docker Integration**:

Update your `Dockerfile` to include SSH configuration:

```dockerfile
# Add SSH support for private repositories
RUN mkdir -p /root/.ssh && \
    ssh-keyscan github.com >> /root/.ssh/known_hosts

# Use SSH mount to access credentials during build
RUN --mount=type=ssh poetry install --no-interaction --no-cache
```

And in your `docker-compose.yml`:

```yaml
services:
  your_service:
    build:
      context: .
      ssh:
        - default  # Uses the SSH agent socket from your host
    # other configuration...
```

4. **Install the package**:

```bash
# Using Poetry (with SSH configured)
poetry install redacto_audit_log_kit
```

## 🧪 Running Tests

The package includes unit tests located in `redacto_audit_log_kit/tests/`. Tests are divided into two categories:

- **Unit Tests**: Tests that don't require external dependencies (default)
- **Integration Tests**: Tests that require a running Loki instance

### Run Unit Tests Only (No Loki Required)

By default, tests requiring a Loki instance are skipped. You can also explicitly set `SKIP_INTEGRATION_TESTS=1`:

```bash
# From the redacto_audit_log_kit subdirectory
cd redacto_audit_log_kit

# Default behavior (skips Loki tests)
python -m unittest discover -s tests -p "test_*.py"

```

### Run All Tests (Including Loki Integration Tests)

To run tests that require a running Loki instance, set `SKIP_INTEGRATION_TESTS=0`:

```bash
# Ensure Loki is running, then:
cd redacto_audit_log_kit
SKIP_INTEGRATION_TESTS=0 python -m unittest discover -s tests -p "test_*.py"
```

### Run Individual Test Files

```bash
# Run specific test file
python -m unittest tests.test_audit_client_flow
python -m unittest tests.test_generate_search_query
python -m unittest tests.test_logql_query_generation
```

### Run with Verbose Output

```bash
# Unit tests only (verbose)
python -m unittest discover -s tests -p "test_*.py" -v

# All tests including Loki integration (verbose)
SKIP_INTEGRATION_TESTS=0 python -m unittest discover -s tests -p "test_*.py" -v
```

## 🔐 Event Signing (HMAC-SHA256)

Starting from the next version, the Audit Log Kit signs all events with HMAC-SHA256 to ensure tamper-proofing of individual log records. This is a **breaking change** that requires configuration before upgrading.

### Migration Guide

**⚠️ Important:** You must configure the signing key on all microservices *before* deploying the updated Audit Log Kit.

#### Step 1: Generate a Signing Key

Generate a secure 256-bit (32-byte) key:

```bash
# Using Python
python -c "import secrets; print(secrets.token_hex(32))"

# Using OpenSSL
openssl rand -hex 32
```

#### Step 2: Configure Environment Variables

Add the signing key to all microservices that use the Audit Log Kit:

```bash
# Required for all services using the Audit Log Kit
export AUDIT_LOG_SIGNING_KEY="your-256-bit-hex-key-here"
```

For Docker deployments, add to your `docker-compose.yml` or secrets management:

```yaml
services:
  your_service:
    environment:
      - AUDIT_LOG_SIGNING_KEY=${AUDIT_LOG_SIGNING_KEY}
```

#### Step 3: Deploy

1. **First**, deploy the environment variable changes to all microservices
2. **Then**, upgrade the Audit Log Kit package across services
3. Verify events are being signed by checking for `event_signature` in structured metadata

### Verifying Event Signatures

To verify an event's integrity:

```python
from redacto_audit_log_kit.signing import verify_event_signature

# event_dict should have: timestamp, body, labels, structured_metadata
signature = event_dict["structured_metadata"]["event_signature"]
is_valid = verify_event_signature(event_dict, signature, signing_key)

if not is_valid:
    # Event has been tampered with
    raise ValueError("Audit log integrity check failed")
```

## 🏷️ Category, Attributes and Event IDs (0.2.0)

Four optional fields on `AuditEvent`. All are additive: an event that sets none of them produces exactly the same labels, structured metadata, body and signature as `main` before 0.2.0 (see Upgrading for services locked to an older commit).

| Field | Type | Written to Loki as |
|---|---|---|
| `log_category` | `consent_lifecycle` \| `system_processing` \| `grievance_rights` | Stream **label**, only when set |
| `attributes` | `dict[str, str]`, keys `^[a-z][a-z0-9_]*$`, max 64 chars, max 100 keys | Structured metadata, each key prefixed `attr_` |
| `event_id` | lowercase canonical UUID of any version: `new_event_id()` for a fresh UUIDv7, or a deterministic UUIDv5 for events that must deduplicate across retries or producers | Structured metadata |
| `actor_type` | `human_user` \| `end_user` \| `service_account` \| `scheduled_job` \| `system` | Structured metadata |

```python
from redacto_audit_log_kit.attributes import build_attributes
from redacto_audit_log_kit.schema import AuditEvent, new_event_id

AuditEvent(
    organization_uuid=org_uuid,
    workspace_uuid=workspace_uuid,
    service_name="consent",
    action="accessed",
    crud="r",
    actor_name=actor_name,
    actor_uuid=actor_uuid,
    resource_type="user_consent",
    resource_uuid=resource_uuid,
    description="Accessed consent history",
    log_category="grievance_rights",
    event_id=new_event_id(),
    actor_type="end_user",
    attributes=build_attributes({"identifier_field": "org_user_id", "result_count": 3}),
)
```

- Put extra detail in `attributes` instead of appending `key=value` text to `description`, and build it with `build_attributes(extra_fields)` rather than by hand. It normalizes keys to `^[a-z][a-z0-9_]*$` (64 chars max), turns values into strings (`true`/`false`, compact JSON with sorted keys for lists and dicts, `str()` otherwise), drops `None`, truncates any value over 8 KB with `...[truncated N bytes]`, keeps the total under 48 KB and at most 100 keys, and lists anything it had to drop in `dropped_attributes` (or `N attributes` when the list itself is too long). When two keys normalize to the same name, the later key in sorted order wins and the other raw key is listed in `dropped_attributes`. `AuditEvent` rejects attributes over these caps, so a hand-built dict can't produce a line Loki refuses. The Go ledger applies the same rules: `redacto_audit_log_kit/tests/fixtures/attributes_golden.json` holds input/output pairs that this package's tests and the ledger's tests (from a byte-identical copy) both assert.
- Personal data is allowed in `description` and `attributes`. Audit logs are the evidence a Data Fiduciary keeps to show compliance with the DPDP Act: they prove who did what to whose data, so they may name the data principal or the operator. The Act allows personal data to be kept after consent is withdrawn or erasure is requested when retention is necessary for the specified purpose or for compliance with law (sections 8(7) and 12(3)), so an erasure request does not delete these rows. They leave Loki only through the per-category retention rules, which set how long each category is kept.
- `log_category` is a label so Loki `retention_stream` rules can keep each DPDP category for its own period. Query it with `SearchQuery(log_category=...)`.
- `event_id` gives every event a stable id for deduplication, including a later backfill from Loki into Postgres. Use a fresh UUIDv7 per request-driven action. For an event that happens at most once per resource and can be re-sent by a retried task or by another producer (consent granted/denied/expired, user linked/nominated), derive a UUIDv5 from a stable key instead with `derive_event_id("consent.event:<uuid>")`, which the Go ledger's `DeriveEventID` reproduces exactly. Validation accepts any UUID version, so don't extract a timestamp from the id. Set `created` in the same place you set `event_id` (the web process, before queueing): if `created` is left for the worker to fill, a retried push gets a new timestamp and Loki can't collapse the duplicate line.
- Every new field is covered by `event_signature`.

### Upgrading

1. Pin a tag instead of `branch = "main"`: `redacto-audit-log-kit = {git = "https://github.com/redactolabs/redacto_audit_log_kit", tag = "v0.2.0"}` and re-lock.
2. Deploy the version bump on its own. No code change is needed and output is unchanged, unless the service's lock points at a kit commit from before April 2026 (`fb2dba8`, when `kb_id` became a label). Such a service also picks up the `kb_id` label with this bump: every event then carries `kb_id` in its signed labels (`null` when unset), so the same event signs differently before and after the bump. Verify a row against the labels stored with it, not against a fixed label list.
3. Only after **every** worker that builds `AuditEvent` from a queued payload runs 0.2.0, start setting the new fields. A 0.1.0 worker silently drops unknown keys, so an event sent with the new fields during a mixed rollout would lose its category and attributes.

## 🗄️ Dual write to audit-server

Each store has its own adapter:

| Adapter | Writes and reads | Base URL |
|---|---|---|
| `GrafanaLokiAdapter` | Loki | `LOKI_BASE_URL` |
| `AuditServerAdapter` | audit-server (Loki-compatible API) | `AUDIT_SERVER_BASE_URL`, e.g. `http://<client-id>:<client-secret>@audit-server:8080/audit`; the credentials are the service's audit-server client, sent as HTTP Basic auth |

Build the client without an adapter and `AUDIT_LOG_BACKEND` picks the adapters:

```python
from redacto_audit_log_kit.client import AuditClient

client = AuditClient()
```

| `AUDIT_LOG_BACKEND` | Adapters the client calls |
|---|---|
| unset or `loki` | `GrafanaLokiAdapter` (as before) |
| `dual` | `GrafanaLokiAdapter`, then `AuditServerAdapter` |
| `audit_server` | `AuditServerAdapter` |

An unknown value, or `dual`/`audit_server` without `AUDIT_SERVER_BASE_URL` or without credentials in it, raises `AuditKitConfigurationError` when the client is built, so a bad deploy fails at startup. A trailing `/` on either base URL is ignored. `AUDIT_SERVER_BASE_URL` set with `loki` logs the warning `audit_server_base_url_ignored` instead of failing, so rolling back to `loki` stays one env change.

A rejected request raises `AuditKitExternalServiceError` with `permanent=False` for a 5xx or 429, which a retry can get past, and `permanent=True` for any other status, because the event or the deploy has to change first. audit-server's 401 and 403 are the exception and stay `permanent=False`: rejected credentials are fixed by a deploy, after which the retry succeeds. A 403 from audit-server means the client's `AUDIT_CLIENTS` entry lacks that `service_name`.

With `dual`:

- The event is defined once, so both stores get the same timestamp and signature.
- Both stores are written even if one fails, so a Loki outage doesn't stop audit-server writes or the other way round. An event is sent only when both accept it; if either fails, `report_event` raises (naming the store, with any second failure as a note; a retryable failure is raised ahead of a permanent one, so a retry still reaches the store that can take the event) and the caller's retry sends it to both again, and each store drops the repeat.
- Reads (`get_events`) go to Loki, the only store with the events from before `dual` was switched on, unless `AUDIT_LOG_READ_FROM` says otherwise.

`AUDIT_LOG_READ_FROM` picks the store reads go to:

| `AUDIT_LOG_READ_FROM` | Reads go to |
|---|---|
| unset | Loki while it is written, otherwise audit-server |
| `loki` | Loki |
| `audit_server` | audit-server |

Naming a store that `AUDIT_LOG_BACKEND` doesn't write, or an unknown value, raises `AuditKitConfigurationError` when the client is built. A client built with an explicit adapter reads from that adapter and ignores both variables.

Moving a service off Loki is then one env change per step, each one reversible:

1. `AUDIT_LOG_BACKEND=dual`: write both, read Loki.
2. `AUDIT_LOG_READ_FROM=audit_server`: write both, read audit-server. Loki is still written, as a fallback.
3. `AUDIT_LOG_BACKEND=audit_server`: write and read audit-server only.

### Reading a page

`get_page` returns an `AuditPage` that is the same whichever store is read, so a service needs no change when reads move:

```python
page = client.get_page(SearchQuery(organization_uuid=org, service_name="consent", limit=10))
page.events           # AuditRecord(timestamp, message, metadata, attributes), newest first
page.next_page_token  # pass back as SearchQuery(page_token=...); None on the last page
```

The token is opaque: pass it back, never parse it. Events that share a timestamp are never lost at a page boundary. `get_page` reads newest first, so it rejects `direction="forward"`. Loki metadata is un-escaped for events from before `LOKI_METADATA_ESCAPED_BEFORE_NS` (all of them when unset), as the services did; audit-server metadata is returned as stored. `get_events` still returns the store's raw JSON.

## 🏷️ Releasing

Releases are cut by [release-please](https://github.com/googleapis/release-please) (`.github/workflows/release-please.yml`), the same setup as `redacto-llm`:

1. Every commit that lands on `main` needs a [conventional commit](https://www.conventionalcommits.org/) message. `feat:` bumps the minor version and `fix:` the patch version; `docs:`, `chore:`, `ci:`, `test:` and `refactor:` don't cut a release. release-please reads commit messages, not PR titles: with a merge commit it reads each commit on the branch (the `Merge pull request …` commit itself is skipped), and with a squash merge it reads the squash commit, which GitHub titles from the PR when the PR has more than one commit. The `conventional-commits` check fails a PR whose title or any commit message doesn't follow the format, so a `feat:` PR made of commits named `Enhancements` can't merge and then never release.
2. On every push to `main`, release-please keeps one release PR open that bumps the version in `pyproject.toml`, the install snippet above and `CHANGELOG.md`.
3. Merging that PR creates the tag `vX.Y.Z` and a GitHub Release. The tag is the artifact; nothing is published to a package index.
4. Services don't pick a release up on their own. Each one moves its pin to the new tag, re-locks with the Poetry version in its `poetry.lock` header, and ships the bump with its next deploy.

## 🏗️ Architecture

The Redacto Audit Log Kit is designed with flexibility in mind, featuring a modular architecture:

- **Client Interface**: A unified entry point for all audit log operations
- **Adapters**: Backend-specific implementations (currently supporting Grafana Loki)
- **Schema**: Standardized data models for audit events and queries
- **Django Integration**: Seamless integration with Django applications


