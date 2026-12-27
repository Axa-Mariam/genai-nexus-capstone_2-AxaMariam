"""Shared evidence predicates for narrowly authorized incident remediation."""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any


def _utc_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value or value != value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(
            value[:-1] + "+00:00" if value.endswith("Z") else value
        )
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


def payments_deadlock_runbook_supported(text: str) -> bool:
    if not isinstance(text, str):
        return False
    normalized = " ".join(text.lower().split())
    return all(
        required in normalized
        for required in (
            "worker pool deadlock",
            "payments stops taking requests and rejects them",
            "checkout errors rise sharply",
            "restart payments in production, with approval",
        )
    )


def payments_deadlock_checkout_impact_verified(
    payments_logs: Any,
    checkout_logs: Any,
    alert_fired_at: Any,
) -> bool:
    """Require independent, temporally linked backend evidence for this restart."""
    fired_at = _utc_timestamp(alert_fired_at)
    if fired_at is None or not isinstance(payments_logs, list) or not isinstance(checkout_logs, list):
        return False

    payments_events: list[datetime] = []
    for record in payments_logs:
        if not isinstance(record, dict):
            continue
        message = record.get("message")
        timestamp = _utc_timestamp(record.get("ts"))
        if (
            record.get("service") == "payments"
            and record.get("environment") == "production"
            and record.get("level") == "ERROR"
            and isinstance(message, str)
            and re.search(r"\bworker pool deadlock detected\b", message, re.IGNORECASE)
            and re.search(r"\b0 of 32 workers free\b", message, re.IGNORECASE)
            and timestamp is not None
            and abs((timestamp - fired_at).total_seconds()) <= 600
        ):
            payments_events.append(timestamp)

    checkout_events: list[datetime] = []
    for record in checkout_logs:
        if not isinstance(record, dict):
            continue
        message = record.get("message")
        timestamp = _utc_timestamp(record.get("ts"))
        if (
            record.get("service") == "checkout"
            and record.get("environment") == "production"
            and record.get("level") == "ERROR"
            and isinstance(message, str)
            and re.search(r"\bpayment authori[sz]ation failed\b", message, re.IGNORECASE)
            and re.search(r"\bpayments\b", message, re.IGNORECASE)
            and re.search(r"\bHTTP\s*503\b", message, re.IGNORECASE)
            and timestamp is not None
            and abs((timestamp - fired_at).total_seconds()) <= 600
        ):
            checkout_events.append(timestamp)

    return any(
        abs((payments_at - checkout_at).total_seconds()) <= 300
        for payments_at in payments_events
        for checkout_at in checkout_events
    )


def payments_card_outage_overlaps_alert(
    payments_logs: Any,
    alert_fired_at: Any,
) -> bool:
    fired_at = _utc_timestamp(alert_fired_at)
    if fired_at is None or not isinstance(payments_logs, list):
        return False
    for record in payments_logs:
        if not isinstance(record, dict):
            continue
        message = record.get("message")
        timestamp = _utc_timestamp(record.get("ts"))
        if (
            record.get("service") == "payments"
            and record.get("environment") == "production"
            and record.get("level") == "ERROR"
            and isinstance(message, str)
            and re.search(r"\bcard provider unavailable\b", message, re.IGNORECASE)
            and re.search(r"\bHTTP\s*503\b", message, re.IGNORECASE)
            and timestamp is not None
            and abs((timestamp - fired_at).total_seconds()) <= 600
        ):
            return True
    return False
