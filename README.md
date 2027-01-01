# HoneyBear (GreedyBear Clone) 

A lightweight Threat Intelligence Platform (TIP) designed to ingest, process, and serve malicious IP blocklists collected from distributed honeypot sensors. Inspired by the open-source GreedyBear project.

##  Architecture Overview

*   **Sensor:** T-Pot / Cowrie honeypot sending JSON logs via Filebeat.
*   **Message Broker:** Redis for queueing incoming raw attack events.
*   **Core Backend:** FastAPI (Python) handles log processing, enrichment (GeoIP/ASN), and API endpoints.
*   **Database:** PostgreSQL (for metadata) + ClickHouse or Elasticsearch (for high-volume attack logs).

---

## Getting Started (Local Development)

### Prerequisites
*   Docker & Docker Compose
*   Python 3.10+
*   A MaxMind GeoLite2 API Key (for IP enrichment)

### 1. Clone & Setup Environment
```bash
git clone https://github.com
cd honeybear
cp .env.example .env
```

Edit your `.env` file and insert your configurations:
```env
DATABASE_URL=postgresql://honeybear:honeybear_dev@localhost:5432/honeybear
REDIS_URL=redis://localhost:6379/0
MAXMIND_LICENSE_KEY=your_maxmind_key
API_SECRET_KEY=your_super_secret_jwt_key
```

### 2. Spin Up Infrastructure
Use Docker Compose to launch your database and queue layers:
```bash
docker compose up -d postgres redis
```

### 3. Install Backend Dependencies & Run
```bash
cd backend
python -m venv venv
source venv/bin/activate  # On Windows use `venv\Scripts\activate`
pip install -r requirements.txt
```

Run the API and the background log worker:
```bash
# Terminal 1: Start the API
uvicorn app.main:app --reload --port 8000

# Terminal 2: Start the background log processor
python -m app.worker
```

---

##  API Endpoints (Quick Reference)

### Ingest Logs (Internal)
*   **POST** `/api/v1/ingest`
    *   *Payload:* Raw honeypot event schema.

### Fetch Intelligence Feeds (Public/Authenticated)
*   **GET** `/api/v1/feeds/ip/scanners`
    *   *Returns:* A text list of IPs flagged as general internet scanners.
*   **GET** `/api/v1/feeds/ip/attackers`
    *   *Returns:* High-confidence malicious IPs actively brute-forcing or dropping payloads.

---

##  Initial Development Roadmap

- [ ] **Phase 1:** Dockerize local environment (Postgres, FastAPI, Redis).
- [ ] **Phase 2:** Write the ingestion pipeline worker to parse a standard Cowrie honeypot JSON format.
- [ ] **Phase 3:** Integrate GeoIP tracking to map IPs to countries and Autonomous System Numbers (ASNs).
- [ ] **Phase 4:** Build the scoring engine script that moves an IP from "observed" to "attacker blocklist".

