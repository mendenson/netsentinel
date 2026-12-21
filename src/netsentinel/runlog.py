"""Structured operational logging for NetSentinel."""
import json
from datetime import datetime, timezone
from typing import TextIO


def write_run_event(
    file: TextIO,
    run_id: str,
    event: str,
    **details,
) -> None:
    """Write a structured operational event as JSON Lines."""

    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "run_id": run_id,
        "event": event,
        "details": details,
    }

    file.write(json.dumps(record) + "\n")
    file.flush()