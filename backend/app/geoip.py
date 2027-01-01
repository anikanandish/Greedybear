"""Optional GeoLite2 lookups for country and autonomous system information."""

import ipaddress
import os
from pathlib import Path

from dotenv import load_dotenv
import geoip2.database

# Paths are optional so development works before GeoLite2 files are installed.
load_dotenv(Path(__file__).resolve().parents[2] / ".env")


def enrich_ip(ip: str) -> dict[str, str]:
    """Return country and ASN labels, using Unknown when data is unavailable."""
    result = {"country": "Unknown", "asn": "Unknown"}

    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return result

    # Do not label private, loopback, link-local, or other non-public addresses.
    if not address.is_global:
        return result

    city_path = os.getenv("GEOIP_CITY_DB_PATH")
    asn_path = os.getenv("GEOIP_ASN_DB_PATH")

    if city_path and Path(city_path).is_file():
        try:
            with geoip2.database.Reader(city_path) as reader:
                country = reader.city(ip).country.name
                if country:
                    result["country"] = country
        except Exception:
            # Missing or stale databases and addresses without records are normal
            # during local setup; keep the worker running with the fallback.
            pass

    if asn_path and Path(asn_path).is_file():
        try:
            with geoip2.database.Reader(asn_path) as reader:
                response = reader.asn(ip)
                number = response.autonomous_system_number
                organization = response.autonomous_system_organization
                if number is not None:
                    result["asn"] = f"AS{number}"
                    if organization:
                        result["asn"] += f" {organization}"
        except Exception:
            pass

    return result
