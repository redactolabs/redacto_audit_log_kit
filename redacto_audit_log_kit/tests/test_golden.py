"""
Replays the golden cases in auditkit/testdata/golden, which the Go kit replays too,
so the two kits cannot drift apart. Each case's output is what this Python kit
produces. After a deliberate behaviour change, rewrite the files with:

    python redacto_audit_log_kit/tests/test_golden.py --write
"""

import hashlib
import json
import os
import pathlib
import sys
import unittest
from typing import Callable, Optional
from unittest import mock

from pydantic import ValidationError

from redacto_audit_log_kit.adapter import AuditServerAdapter, GrafanaLokiAdapter
from redacto_audit_log_kit.attributes import build_attributes
from redacto_audit_log_kit.core import LokiProtocolAdapter
from redacto_audit_log_kit.events import define_event
from redacto_audit_log_kit.exceptions import (
    AuditKitConfigurationError,
    AuditKitExternalServiceError,
    AuditKitInvalidDataError,
)
from redacto_audit_log_kit.factory import adapters_from_env, reader_from_env
from redacto_audit_log_kit.schema import AuditEvent, SearchQuery, derive_event_id
from redacto_audit_log_kit.signing import (
    _canonical_representation,
    compute_event_signature,
)

GOLDEN_DIR = pathlib.Path(__file__).resolve().parents[2] / "auditkit" / "testdata" / "golden"
ATTRIBUTES_FIXTURE = pathlib.Path(__file__).parent / "fixtures" / "attributes_golden.json"

KEY = "golden-signing-key"
TS = 1_795_219_200_123_456_789
ORG = "11111111-2222-3333-4444-555555555555"
LOKI_URL = "http://loki:3100"
AUDIT_SERVER_URL = "http://consent:secret@audit-server:8080/audit"
ENV_KEYS = (
    "AUDIT_LOG_BACKEND",
    "AUDIT_LOG_READ_FROM",
    "LOKI_BASE_URL",
    "AUDIT_SERVER_BASE_URL",
    "AUDIT_LOG_SIGNING_KEY",
    "LOKI_METADATA_ESCAPED_BEFORE_NS",
)


def signed(body: Optional[str], labels: dict, metadata: dict, timestamp: int = TS) -> dict:
    return {
        "timestamp": timestamp,
        "body": body,
        "labels": labels,
        "structured_metadata": metadata,
    }


def tie_id(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()[:16]


SIGNING_CASES = [
    {"name": "ascii", "key": KEY, "event": signed(
        body="consent granted",
        labels={"organization_uuid": ORG, "service_name": "consent"},
        metadata={"action": "consent.granted", "crud": "create"})},
    {"name": "non_ascii_and_html", "key": KEY, "event": signed(
        body="Data Principal granted consent for notice 'गोपनीयता <v1> & co'",
        labels={"organization_uuid": "org-123", "service_name": "consent", "workspace_uuid": "ws-456"},
        metadata={"actor_name": "ज़ैद", "resource_name": "✅🙂 a\u2028b"})},
    {"name": "escapes", "key": KEY, "event": signed(
        body='quote " backslash \\ tab \t newline \n cr \r bell \x07 del \x7f',
        labels={"organization_uuid": "o\\1", "service_name": "consent"},
        metadata={"resource_name": 'C:\\path\\"x"', "z_last": "", "a_first": "1"})},
    {"name": "null_labels_and_body", "key": KEY, "event": signed(
        body=None,
        labels={"organization_uuid": ORG, "service_name": "consent", "workspace_uuid": None, "kb_id": None},
        metadata={"action": "x"})},
    {"name": "signature_key_is_excluded", "key": KEY, "event": signed(
        body="b", labels={"organization_uuid": ORG}, metadata={"action": "x", "event_signature": "deadbeef"})},
    {"name": "short_key", "key": "k", "event": signed(body="b", labels={}, metadata={})},
]

EVENT = {
    "organization_uuid": ORG,
    "workspace_uuid": "ws-1",
    "vrm_vendor_id": "unknown",
    "service_name": "consent",
    "action": "consent.granted",
    "crud": "create",
    "source_ip": "10.0.0.1",
    "actor_name": "Asha",
    "actor_uuid": "a-1",
    "resource_name": 'notice "v1"',
    "resource_uuid": "r-1",
    "resource_type": "notice",
    "description": "consent granted",
    "created": TS,
}

DEFINE_CASES = [
    {"name": "full", "key": KEY, "event": {
        **EVENT, "log_category": "consent_lifecycle", "actor_type": "end_user",
        "event_id": "0190f5b2-7a3c-7d4e-8f00-123456789abc",
        "attributes": {"reason": "manual", "count": "3"}}},
    {"name": "minimal", "key": KEY, "event": {
        "organization_uuid": ORG, "service_name": "consent", "created": TS}},
    {"name": "empty_strings_are_kept", "key": KEY, "event": {
        **EVENT, "resource_name": "", "resource_uuid": "", "kb_id": ""}},
    {"name": "no_description", "key": KEY, "event": {
        "organization_uuid": ORG, "service_name": "vrm", "vrm_vendor_id": "v-1",
        "action": "vendor.created", "created": TS}},
    {"name": "created_in_seconds", "key": KEY, "event": {**EVENT, "created": 1_700_000_000}},
    {"name": "negative_created", "key": KEY, "event": {**EVENT, "created": -20_000_000_000}},
    {"name": "bad_event_id", "key": KEY, "event": {**EVENT, "event_id": "not-a-uuid"}},
    {"name": "uppercase_event_id", "key": KEY, "event": {
        **EVENT, "event_id": "0190F5B2-7A3C-7D4E-8F00-123456789ABC"}},
    {"name": "bad_attribute_key", "key": KEY, "event": {**EVENT, "attributes": {"Bad-Key": "x"}}},
    {"name": "attribute_key_too_long", "key": KEY, "event": {**EVENT, "attributes": {"k" * 65: "x"}}},
    {"name": "attribute_value_too_long", "key": KEY, "event": {**EVENT, "attributes": {"k": "x" * 8193}}},
    {"name": "attribute_value_at_limit", "key": KEY, "event": {**EVENT, "attributes": {"k": "é" * 4096}}},
    {"name": "too_many_attributes", "key": KEY, "event": {
        **EVENT, "attributes": {f"k{i}": "x" for i in range(101)}}},
    {"name": "attributes_total_too_large", "key": KEY, "event": {
        **EVENT, "attributes": {f"k{i}": "x" * 8000 for i in range(7)}}},
    {"name": "unknown_log_category", "key": KEY, "event": {**EVENT, "log_category": "billing"}},
    {"name": "unknown_actor_type", "key": KEY, "event": {**EVENT, "actor_type": "robot"}},
]

EVENT_ID_CASES = [
    {"name": name, "key": key}
    for name, key in [
        ("ascii", "consent:granted:123"),
        ("empty", ""),
        ("unicode", "गोपनीयता:✅"),
    ]
]

QUERY = {"organization_uuid": ORG, "service_name": "consent"}

LOGQL_CASES = [
    {"name": "labels_only", "query": {**QUERY, "workspace_uuid": "ws-1", "vrm_vendor_id": "unknown"}},
    {"name": "labels_and_filters", "query": {
        **QUERY, "action": "consent.granted", "actor_uuid": "a-1", "crud": "create",
        "log_category": "consent_lifecycle", "event_id": "0190f5b2-7a3c-7d4e-8f00-123456789abc",
        "actor_type": "human_user"}},
    {"name": "quoting", "query": {**QUERY, "resource_name": 'a "b" \\ c\nd', "description": "गोपनीयता"}},
    {"name": "no_labels", "query": {"action": "x"}},
    {"name": "start_in_seconds", "query": {**QUERY, "start": 1_700_000_000, "end": 1_700_000_600}},
    {"name": "params", "query": {
        **QUERY, "limit": 25, "start": 1_700_000_000_000_000_000, "end": TS,
        "since": "1h", "interval": "5m", "direction": "backward"}},
    {"name": "page_token_is_not_a_query_param", "query": {**QUERY, "page_token": "123"}},
    {"name": "limit_too_large", "query": {**QUERY, "limit": 1001}},
    {"name": "negative_start", "query": {**QUERY, "start": -1}},
]


def stream(metadata: dict, values: list) -> dict:
    return {"stream": metadata, "values": [list(v) for v in values]}


def loki_response(streams: list) -> dict:
    return {"status": "success", "data": {"resultType": "streams", "result": streams}}


ESCAPED = {"organization_uuid": "o\\\\1", "service_name": "consent", "resource_name": 'a \\"b\\"'}
TIE = [
    stream(metadata={"event_signature": "aaa"}, values=[[str(TS), "a"]]),
    stream(metadata={"event_signature": "ccc"}, values=[[str(TS), "c"]]),
    stream(metadata={"event_signature": "bbb"}, values=[[str(TS), "b"]]),
]

PAGE_CASES = [
    {"name": "merges_streams_newest_first_with_token", "store": "loki", "escaped_before": None,
     "query": {**QUERY, "limit": 3},
     "response": loki_response(streams=[
         stream(metadata={"service_name": "consent", "action": "a", "event_signature": "s1"},
                values=[[str(TS + 50), "l50"], [str(TS + 10), "l10"]]),
         stream(metadata={"service_name": "consent", "action": "b", "event_signature": "s2"},
                values=[[str(TS + 40), "l40"], [str(TS + 30), "l30"]])])},
    {"name": "last_page_has_no_token", "store": "loki", "escaped_before": None,
     "query": {**QUERY, "limit": 3},
     "response": loki_response(streams=[
         stream(metadata={"action": "a"}, values=[[str(TS + 2), "x"], [str(TS + 1), "y"]])])},
    {"name": "token_sets_end", "store": "audit_server", "escaped_before": None,
     "query": {**QUERY, "limit": 2, "page_token": str(TS)}, "response": loki_response(streams=[])},
    {"name": "default_limit", "store": "loki", "escaped_before": None,
     "query": QUERY, "response": loki_response(streams=[])},
    {"name": "bad_token", "store": "loki", "escaped_before": None,
     "query": {**QUERY, "page_token": "next"}, "response": loki_response(streams=[])},
    {"name": "attributes_are_split_out", "store": "loki", "escaped_before": None,
     "query": QUERY, "response": loki_response(streams=[
         stream(metadata={"action": "a", "attr_reason": "manual", "attr_count": "3"}, values=[[str(TS), "m"]])])},
    {"name": "ties_order_by_signature", "store": "audit_server", "escaped_before": None,
     "query": QUERY, "response": loki_response(streams=[
         stream(metadata={"event_signature": "aaa"}, values=[[str(TS), "first"]]),
         stream(metadata={"event_signature": "ccc"}, values=[[str(TS), "second"]]),
         stream(metadata={"event_signature": "bbb"}, values=[[str(TS), "third"]]),
         stream(metadata={}, values=[[str(TS), "zzz-no-signature"]])])},
    {"name": "a_tie_at_the_page_end_carries_the_returned_ids", "store": "audit_server", "escaped_before": None,
     "query": {**QUERY, "limit": 2},
     "response": loki_response(streams=[
         stream(metadata={"event_signature": "s1"}, values=[[str(TS + 20), "newer"]]), *TIE])},
    {"name": "a_tie_token_asks_for_its_timestamp_again_and_skips_what_it_returned",
     "store": "audit_server", "escaped_before": None,
     "query": {**QUERY, "limit": 2, "page_token": f"{TS}:{tie_id(key='ccc')}"},
     "response": loki_response(streams=[
         *TIE, stream(metadata={"event_signature": "s0"}, values=[[str(TS - 10), "older"]])])},
    {"name": "a_tie_longer_than_a_page_keeps_every_returned_id", "store": "loki", "escaped_before": None,
     "query": {**QUERY, "limit": 1, "page_token": f"{TS}:{tie_id(key='ccc')}"},
     "response": loki_response(streams=TIE)},
    {"name": "malformed_tie_token", "store": "loki", "escaped_before": None,
     "query": {**QUERY, "page_token": f"{TS}:xyz"}, "response": loki_response(streams=[])},
    {"name": "forward_direction", "store": "loki", "escaped_before": None,
     "query": {**QUERY, "direction": "forward"}, "response": loki_response(streams=[])},
    {"name": "loki_unescapes_except_labels", "store": "loki", "escaped_before": None,
     "query": QUERY, "response": loki_response(streams=[stream(metadata=ESCAPED, values=[[str(TS), "m"]])])},
    {"name": "loki_cutover", "store": "loki", "escaped_before": TS + 20,
     "query": QUERY, "response": loki_response(streams=[
         stream(metadata=ESCAPED, values=[[str(TS + 30), "new"], [str(TS + 10), "old"]])])},
    {"name": "audit_server_left_as_stored", "store": "audit_server", "escaped_before": None,
     "query": QUERY, "response": loki_response(streams=[stream(metadata=ESCAPED, values=[[str(TS), "m"]])])},
    {"name": "invalid_escape_is_kept", "store": "loki", "escaped_before": None,
     "query": QUERY, "response": loki_response(streams=[
         stream(metadata={"resource_name": "bad \\x escape"}, values=[[str(TS), "m"]])])},
    {"name": "third_value_element_is_ignored", "store": "loki", "escaped_before": None,
     "query": QUERY, "response": loki_response(streams=[
         stream(metadata={"action": "a"}, values=[[str(TS), "m", {"extra": "1"}]])])},
    {"name": "empty_response", "store": "loki", "escaped_before": None,
     "query": QUERY, "response": {"status": "success", "data": {"resultType": "streams", "result": []}}},
]

ERROR_CASES = [
    {"name": f"{store}_{status}", "store": store, "status": status}
    for store in ("loki", "audit_server")
    for status in (400, 401, 403, 404, 413, 415, 422, 429, 500, 502, 503)
]


def env(**values: str) -> dict:
    base = {"AUDIT_LOG_SIGNING_KEY": KEY, "LOKI_BASE_URL": LOKI_URL}
    return {**base, **values}


ENV_CASES = [
    {"name": "unset_is_loki", "env": env()},
    {"name": "loki", "env": env(AUDIT_LOG_BACKEND="loki")},
    {"name": "loki_ignores_an_audit_server_url", "env": env(
        AUDIT_LOG_BACKEND="loki", AUDIT_SERVER_BASE_URL=AUDIT_SERVER_URL)},
    {"name": "dual", "env": env(AUDIT_LOG_BACKEND="dual", AUDIT_SERVER_BASE_URL=AUDIT_SERVER_URL)},
    {"name": "dual_case_and_spaces", "env": env(
        AUDIT_LOG_BACKEND=" Dual ", AUDIT_SERVER_BASE_URL=AUDIT_SERVER_URL)},
    {"name": "audit_server", "env": env(
        AUDIT_LOG_BACKEND="audit_server", AUDIT_SERVER_BASE_URL=AUDIT_SERVER_URL)},
    {"name": "dual_read_audit_server", "env": env(
        AUDIT_LOG_BACKEND="dual", AUDIT_LOG_READ_FROM="audit_server",
        AUDIT_SERVER_BASE_URL=AUDIT_SERVER_URL)},
    {"name": "dual_read_loki", "env": env(
        AUDIT_LOG_BACKEND="dual", AUDIT_LOG_READ_FROM=" LOKI ", AUDIT_SERVER_BASE_URL=AUDIT_SERVER_URL)},
    {"name": "trailing_slashes", "env": env(
        AUDIT_LOG_BACKEND="dual", LOKI_BASE_URL=LOKI_URL + "//", AUDIT_SERVER_BASE_URL=AUDIT_SERVER_URL + "/")},
    {"name": "unknown_backend", "env": env(AUDIT_LOG_BACKEND="both")},
    {"name": "empty_backend", "env": env(AUDIT_LOG_BACKEND="")},
    {"name": "blank_backend", "env": env(AUDIT_LOG_BACKEND="  ")},
    {"name": "unknown_read_from", "env": env(
        AUDIT_LOG_BACKEND="dual", AUDIT_LOG_READ_FROM="postgres", AUDIT_SERVER_BASE_URL=AUDIT_SERVER_URL)},
    {"name": "read_from_a_store_not_written", "env": env(AUDIT_LOG_READ_FROM="audit_server")},
    {"name": "dual_without_audit_server_url", "env": env(AUDIT_LOG_BACKEND="dual")},
    {"name": "audit_server_url_without_credentials", "env": env(
        AUDIT_LOG_BACKEND="dual", AUDIT_SERVER_BASE_URL="http://audit-server:8080/audit")},
    {"name": "audit_server_url_without_secret", "env": env(
        AUDIT_LOG_BACKEND="dual", AUDIT_SERVER_BASE_URL="http://consent@audit-server:8080/audit")},
    {"name": "no_signing_key", "env": {"LOKI_BASE_URL": LOKI_URL}},
]


def compute_signing(case: dict) -> dict:
    event = case["event"]
    return {
        "canonical": _canonical_representation(event_dict=event),
        "signature": compute_event_signature(event_dict=event, signing_key=case["key"]),
    }


def compute_define(case: dict) -> dict:
    try:
        defined = define_event(audit_log_entry=AuditEvent(**case["event"]), signing_key=case["key"])
    except (ValidationError, AuditKitInvalidDataError):
        return {"error": "invalid_data"}
    return {"defined": defined}


def compute_event_id(case: dict) -> dict:
    return {"event_id": derive_event_id(key=case["key"])}


def parse_logql(query: str) -> tuple[list, list]:
    """Splits a LogQL query into its label matchers and pipeline filters, unordered."""
    decoder = json.JSONDecoder()
    matchers, filters = [], []
    target, i = matchers, 1
    while i < len(query):
        if query[i] == "}":
            target, i = filters, i + 1
        elif query[i] in " ,|":
            i += 1
        else:
            eq = query.index("=", i)
            value, end = decoder.raw_decode(query, eq + 1)
            target.append([query[i:eq], value])
            i = end
    return sorted(matchers), sorted(filters)


def compute_logql(case: dict) -> dict:
    try:
        query = SearchQuery(**case["query"])
    except ValidationError:
        return {"error": "invalid_data"}
    params = GrafanaLokiAdapter().generate_search_query(search_query=query)
    matchers, filters = parse_logql(query=params.pop("query"))
    return {"matchers": matchers, "filters": filters, "params": params}


def adapter_for(store: str) -> LokiProtocolAdapter:
    return {"loki": GrafanaLokiAdapter, "audit_server": AuditServerAdapter}[store]()


def compute_page(case: dict) -> dict:
    escaped = case["escaped_before"]
    with mock.patch.dict(os.environ):
        os.environ.pop("LOKI_METADATA_ESCAPED_BEFORE_NS", None)
        if escaped is not None:
            os.environ["LOKI_METADATA_ESCAPED_BEFORE_NS"] = str(escaped)
        adapter = adapter_for(store=case["store"])
        with mock.patch.object(adapter, "get_events", return_value=case["response"]) as get:
            try:
                page = adapter.get_page(search_query=SearchQuery(**case["query"]))
            except AuditKitInvalidDataError:
                return {"error": "invalid_data"}
    sent = get.call_args.args[0]
    return {"sent": {"limit": sent.limit, "end": sent.end}, "page": page.model_dump()}


def compute_error(case: dict) -> dict:
    response = mock.Mock(status_code=case["status"], text="store said no")
    defined = define_event(audit_log_entry=AuditEvent(**DEFINE_CASES[1]["event"]), signing_key=KEY)
    with mock.patch("redacto_audit_log_kit.core.requests.post", return_value=response):
        try:
            adapter_for(store=case["store"]).report_event(defined_event_dict=defined)
        except AuditKitExternalServiceError as e:
            message = str(e)
            hint = message.rsplit(" (", 1)[1][:-1] if message.endswith(")") else ""
            return {"permanent": e.permanent, "hint": hint}
    return {"error": "none"}


def compute_env(case: dict) -> dict:
    with mock.patch.dict(os.environ, case["env"], clear=False):
        for name in ENV_KEYS:
            if name not in case["env"]:
                os.environ.pop(name, None)
        try:
            adapters = adapters_from_env()
            reader = reader_from_env(adapters=adapters)
        except AuditKitConfigurationError:
            return {"error": "configuration"}
    return {
        "writers": [a.name for a in adapters],
        "reader": reader.name,
        "base_urls": [a.base_url() for a in adapters],
    }


ATTRIBUTE_LIMIT_CASES = [
    {"name": "truncates_ascii", "input": {"note": "x" * 9000}},
    {"name": "truncates_on_a_two_byte_boundary", "input": {"note": "é" * 4500 + "x"}},
    {"name": "truncates_on_a_four_byte_boundary", "input": {"note": "🙂" * 2300}},
    {"name": "keeps_at_most_99_and_reports_the_rest", "input": {f"k{i:03d}": "v" for i in range(150)}},
    {"name": "a_long_report_becomes_a_count", "input": {f"key_{i:03d}_{'x' * 40}": "v" for i in range(300)}},
    {"name": "drops_what_does_not_fit_the_total", "input": {f"k{i}": "x" * 8000 for i in range(8)}},
    {"name": "normalized_key_collides_with_a_dropped_one", "input": {"A.B": "1", "a_b": "2", "a-b": "3"}},
]


def attributes_cases() -> list:
    fixture = [{"name": c["name"], "input": c["input"]} for c in json.loads(ATTRIBUTES_FIXTURE.read_text())]
    return fixture + ATTRIBUTE_LIMIT_CASES


def compute_attributes(case: dict) -> dict:
    return {"output": build_attributes(extra_fields=case["input"])}


SUITES: dict[str, tuple[Callable[[], list], Callable[[dict], dict]]] = {
    "signing": (lambda: SIGNING_CASES, compute_signing),
    "define_event": (lambda: DEFINE_CASES, compute_define),
    "event_id": (lambda: EVENT_ID_CASES, compute_event_id),
    "attributes": (attributes_cases, compute_attributes),
    "logql": (lambda: LOGQL_CASES, compute_logql),
    "page": (lambda: PAGE_CASES, compute_page),
    "errors": (lambda: ERROR_CASES, compute_error),
    "env": (lambda: ENV_CASES, compute_env),
}


def build(suite: str) -> list:
    cases, compute = SUITES[suite]
    stores = {"AUDIT_LOG_SIGNING_KEY": KEY, "LOKI_BASE_URL": LOKI_URL, "AUDIT_SERVER_BASE_URL": AUDIT_SERVER_URL}
    with mock.patch.dict(os.environ, stores):
        return [{**case, "want": compute(case)} for case in cases()]


def golden_path(suite: str) -> pathlib.Path:
    return GOLDEN_DIR / f"{suite}.json"


class TestGolden(unittest.TestCase):
    def test_success_every_golden_file_matches_this_kit(self):
        for suite in SUITES:
            with self.subTest(suite=suite):
                stored = json.loads(golden_path(suite=suite).read_text())
                self.assertEqual(
                    stored,
                    json.loads(json.dumps(build(suite=suite))),
                    f"{suite}.json is stale; rerun with --write after a deliberate change",
                )


if __name__ == "__main__" and "--write" in sys.argv:
    GOLDEN_DIR.mkdir(parents=True, exist_ok=True)
    for name in SUITES:
        golden_path(suite=name).write_text(
            json.dumps(build(suite=name), indent=2, ensure_ascii=False, sort_keys=True) + "\n"
        )
        print("wrote", golden_path(suite=name))
elif __name__ == "__main__":
    unittest.main()
