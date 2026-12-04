import logging
import os

from redacto_audit_log_kit.adapter import AuditServerAdapter, GrafanaLokiAdapter
from redacto_audit_log_kit.constants import (
    AUDIT_LOG_BACKEND_AUDIT_SERVER,
    AUDIT_LOG_BACKEND_DUAL,
    AUDIT_LOG_BACKEND_ENV,
    AUDIT_LOG_BACKEND_LOKI,
    AUDIT_LOG_READ_FROM_ENV,
    AUDIT_SERVER_BASE_URL_ENV,
)
from redacto_audit_log_kit.exceptions import AuditKitConfigurationError

logger = logging.getLogger(__name__)

BACKENDS = {
    AUDIT_LOG_BACKEND_LOKI: (GrafanaLokiAdapter,),
    AUDIT_LOG_BACKEND_DUAL: (GrafanaLokiAdapter, AuditServerAdapter),
    AUDIT_LOG_BACKEND_AUDIT_SERVER: (AuditServerAdapter,),
}


def adapters_from_env() -> list:
    """
    Builds the adapters AUDIT_LOG_BACKEND names, in write order: "loki" (the default
    when unset), "dual" (Loki, then audit-server) or "audit_server". A bad value or
    URL raises here, so a bad deploy fails at startup instead of on every event.
    """
    backend = os.getenv(AUDIT_LOG_BACKEND_ENV, AUDIT_LOG_BACKEND_LOKI).strip().lower()
    if backend not in BACKENDS:
        raise AuditKitConfigurationError(
            f"{AUDIT_LOG_BACKEND_ENV}={backend!r} is not one of {', '.join(BACKENDS)}."
        )
    if os.getenv(AUDIT_SERVER_BASE_URL_ENV) and AuditServerAdapter not in BACKENDS[backend]:
        # Warn rather than fail: rolling back to loki must not need a second env change.
        logger.warning(
            f"audit_server_base_url_ignored {AUDIT_LOG_BACKEND_ENV}={backend} "
            f"writes no audit-server; set it to {AUDIT_LOG_BACKEND_DUAL} to write there"
        )
    return [adapter() for adapter in BACKENDS[backend]]


def reader_from_env(adapters: list):
    """
    Picks which of the written adapters reads go to. AUDIT_LOG_READ_FROM names "loki"
    or "audit_server"; unset, reads go to Loki while it is written, because only Loki
    holds the events from before audit-server was switched on.
    """
    read_from = os.getenv(AUDIT_LOG_READ_FROM_ENV, "").strip().lower()
    if not read_from:
        return next((a for a in adapters if a.name == AUDIT_LOG_BACKEND_LOKI), adapters[0])
    reader = next((a for a in adapters if a.name == read_from), None)
    if reader is None:
        raise AuditKitConfigurationError(
            f"{AUDIT_LOG_READ_FROM_ENV}={read_from!r} names no store {AUDIT_LOG_BACKEND_ENV} writes."
        )
    return reader
