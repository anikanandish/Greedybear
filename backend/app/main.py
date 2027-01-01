"""Small in-memory API for collecting Cowrie honeypot events."""

from collections import Counter
from typing import Optional

from fastapi import FastAPI
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

app = FastAPI(title="HoneyBear")

# Events are kept only for as long as this server process is running.
events: list[dict] = []


class CowrieEvent(BaseModel):
    """The small subset of a Cowrie log entry used in this first step."""

    src_ip: str
    eventid: str
    timestamp: str
    message: Optional[str] = None


@app.get("/")
def health_check() -> dict[str, str]:
    """Report that the API is running."""
    return {"status": "ok", "service": "HoneyBear"}


@app.post("/api/v1/ingest")
def ingest_event(event: CowrieEvent) -> dict[str, int | str]:
    """Store one event and report how many events have been received."""
    events.append(event.model_dump())
    return {"status": "stored", "stored_count": len(events)}


def ips_with_event_count(minimum: int, maximum: Optional[int] = None) -> str:
    """Build a newline-separated feed, preserving each IP's first-seen order."""
    counts = Counter(event["src_ip"] for event in events)
    ordered_ips = dict.fromkeys(event["src_ip"] for event in events)
    matching_ips = [
        ip
        for ip in ordered_ips
        if counts[ip] >= minimum and (maximum is None or counts[ip] <= maximum)
    ]
    return "\n".join(matching_ips)


@app.get("/api/v1/feeds/ip/scanners", response_class=PlainTextResponse)
def scanner_feed() -> str:
    """Return IPs with one or two observed events as plain text."""
    return ips_with_event_count(1, 2)


@app.get("/api/v1/feeds/ip/attackers", response_class=PlainTextResponse)
def attacker_feed() -> str:
    """Return IPs with three or more observed events as plain text."""
    return ips_with_event_count(3)
