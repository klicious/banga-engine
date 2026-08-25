"""Shared wire clock for the banga source adapters.

The single fixed-width UTC ISO-8601 formatter (``...mmmZ``) used by every source
adapter that emits the banga wire envelope (``github`` / ``telegram`` / ``dooray``).
Exactly three fractional-second digits guarantee constant width so that string
comparison preserves chronological ordering (the queue's sortability rule).

Ported verbatim (logic) from the predecessor service's ``sam/src/_wireclock.py`` as part of the
2026-07-30 source-adapter migration (P0). stdlib only — it deploys with the ingest
Lambda (same CodeUri) and needs no package import.
"""

from __future__ import annotations

from datetime import UTC, datetime


def to_iso(dt: datetime) -> str:
    """Normalize any datetime to fixed-width UTC ISO-8601 (``...mmmZ``).

    Naive datetimes are assumed to be UTC; aware datetimes are converted to UTC.
    Exactly three fractional-second digits guarantee constant width so that string
    comparison preserves chronological ordering.
    """
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    dt = dt.astimezone(UTC)
    millis = dt.microsecond // 1000
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{millis:03d}Z"
