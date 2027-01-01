"""Background worker that moves queued events into PostgreSQL."""

import json
import os
from datetime import datetime
from pathlib import Path

import redis
from dotenv import load_dotenv
from sqlalchemy import select

from app.db import Event, ObservedIP, SessionLocal, create_tables
from app.geoip import enrich_ip

load_dotenv(Path(__file__).resolve().parents[2] / ".env")

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
QUEUE_NAME = "honeybear:events"
redis_client = redis.Redis.from_url(REDIS_URL, decode_responses=True)


def parse_timestamp(value: str) -> datetime:
    """Parse an ISO 8601 timestamp, including the common trailing Z form."""
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def process_event(payload: dict) -> None:
    """Save an event and update its source IP's total and classification."""
    with SessionLocal.begin() as session:
        ip_record = session.scalar(
            select(ObservedIP).where(ObservedIP.src_ip == payload["src_ip"])
        )
        if ip_record is None:
            ip_record = ObservedIP(
                src_ip=payload["src_ip"],
                hit_count=0,
                status="observed",
                country=None,
                asn=None,
            )
            session.add(ip_record)
            session.flush()

        # Enrich new IPs and retry later if earlier lookups had no data.
        if ip_record.country in (None, "", "Unknown") or ip_record.asn in (
            None,
            "",
            "Unknown",
        ):
            details = enrich_ip(payload["src_ip"])
            ip_record.country = details["country"]
            ip_record.asn = details["asn"]

        session.add(
            Event(
                src_ip=payload["src_ip"],
                eventid=payload["eventid"],
                timestamp=parse_timestamp(payload["timestamp"]),
                message=payload.get("message"),
            )
        )
        ip_record.hit_count += 1
        if ip_record.hit_count >= 3:
            ip_record.status = "attacker"
        elif ip_record.hit_count >= 1:
            ip_record.status = "scanner"


def main() -> None:
    """Wait for events and persist them until the worker is stopped."""
    create_tables()
    print(f"HoneyBear worker listening on Redis queue '{QUEUE_NAME}'")
    while True:
        # BLPOP waits efficiently until an event is available.
        item = redis_client.blpop(QUEUE_NAME, timeout=0)
        if item is None:
            continue
        _, raw_event = item
        try:
            process_event(json.loads(raw_event))
            print(f"Stored event from {json.loads(raw_event)['src_ip']}")
        except Exception as exc:
            # Log malformed events or database errors instead of killing the worker.
            print(f"Could not process queued event: {exc}")


if __name__ == "__main__":
    main()
