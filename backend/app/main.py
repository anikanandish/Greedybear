"""HTTP API for queuing Cowrie honeypot events and serving IP feeds."""

import json
import os
from pathlib import Path
from typing import Optional

import redis
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel
from sqlalchemy import select

from app.db import ObservedIP, SessionLocal, create_tables

# Load the project-level .env file when running locally from backend/.
load_dotenv(Path(__file__).resolve().parents[2] / ".env")

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
QUEUE_NAME = "honeybear:events"
redis_client = redis.Redis.from_url(REDIS_URL, decode_responses=True)

app = FastAPI(title="HoneyBear")


class CowrieEvent(BaseModel):
    """The small subset of a Cowrie log entry accepted by this API."""

    src_ip: str
    eventid: str
    timestamp: str
    message: Optional[str] = None


@app.on_event("startup")
def initialize_database() -> None:
    """Create the small set of database tables if they do not exist yet."""
    create_tables()


@app.get("/")
def health_check() -> dict[str, str]:
    """Report that the API is running."""
    return {"status": "ok", "service": "HoneyBear"}


@app.post("/api/v1/ingest")
def ingest_event(event: CowrieEvent) -> dict[str, int | str]:
    """Put one event on Redis for the worker to save to PostgreSQL."""
    try:
        queue_length = redis_client.rpush(QUEUE_NAME, json.dumps(event.model_dump()))
    except redis.RedisError as exc:
        raise HTTPException(status_code=503, detail="Event queue is unavailable") from exc
    return {"status": "queued", "queue_length": queue_length}


def feed_for_status(status: str) -> str:
    """Read matching IPs from PostgreSQL in the order they were first seen."""
    with SessionLocal() as session:
        ips = session.scalars(
            select(ObservedIP.src_ip)
            .where(ObservedIP.status == status)
            .order_by(ObservedIP.id)
        ).all()
    return "\n".join(ips)


@app.get("/api/v1/feeds/ip/scanners", response_class=PlainTextResponse)
def scanner_feed() -> str:
    """Return IPs with one or two events as plain text."""
    return feed_for_status("scanner")


@app.get("/api/v1/feeds/ip/attackers", response_class=PlainTextResponse)
def attacker_feed() -> str:
    """Return IPs with three or more events as plain text."""
    return feed_for_status("attacker")


@app.get("/api/v1/feeds/ip/details")
def ip_details() -> list[dict[str, int | str | None]]:
    """Return the stored classification and enrichment for every observed IP."""
    with SessionLocal() as session:
        records = session.scalars(select(ObservedIP).order_by(ObservedIP.id)).all()
        return [
            {
                "src_ip": record.src_ip,
                "status": record.status,
                "hit_count": record.hit_count,
                "country": record.country,
                "asn": record.asn,
            }
            for record in records
        ]
