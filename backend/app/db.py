"""Database configuration and models for observed IPs and their events."""

import os
from datetime import datetime
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy import DateTime, ForeignKey, Integer, String, create_engine, text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

# Look for .env at the repository root, even when commands run from backend/.
load_dotenv(Path(__file__).resolve().parents[2] / ".env")

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql://honeybear:honeybear_dev@localhost:5432/honeybear",
)


class Base(DeclarativeBase):
    """Base class shared by the SQLAlchemy models."""


class ObservedIP(Base):
    """One row per source IP, with its current classification and hit count."""

    __tablename__ = "observed_ips"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    src_ip: Mapped[str] = mapped_column(String(45), unique=True, index=True)
    hit_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="observed", nullable=False)
    country: Mapped[str | None] = mapped_column(String(128), nullable=True)
    asn: Mapped[str | None] = mapped_column(String(256), nullable=True)


class Event(Base):
    """A single honeypot event associated with its source IP."""

    __tablename__ = "events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    src_ip: Mapped[str] = mapped_column(
        String(45), ForeignKey("observed_ips.src_ip"), index=True, nullable=False
    )
    eventid: Mapped[str] = mapped_column(String(128), nullable=False)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    message: Mapped[str | None] = mapped_column(String, nullable=True)


engine = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


def create_tables() -> None:
    """Create tables and add enrichment columns to an existing local database."""
    Base.metadata.create_all(bind=engine)
    # create_all does not change existing tables, so add these columns safely
    # when upgrading a database created during the earlier development steps.
    with engine.begin() as connection:
        connection.execute(text(
            "ALTER TABLE observed_ips "
            "ADD COLUMN IF NOT EXISTS country VARCHAR(128)"
        ))
        connection.execute(text(
            "ALTER TABLE observed_ips "
            "ADD COLUMN IF NOT EXISTS asn VARCHAR(256)"
        ))
