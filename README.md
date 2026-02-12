# Infrasure — Internet Risk Intelligence Platform

A real-time internet infrastructure risk scoring and monitoring platform built for cyber insurance underwriters. Infrasure scans a company's public internet footprint — DNS, SSL/TLS, email authentication, security headers, third-party dependencies, and domain registration health — and produces a weighted 0–100 resilience score with actionable findings.

---

## Table of Contents

- [Key Features](#key-features)
- [Architecture](#architecture)
- [Quick Start](#quick-start)
  - [Docker Compose (recommended)](#docker-compose-recommended)
  - [Bare-metal](#bare-metal)
- [Demo Credentials](#demo-credentials)
- [API Reference](#api-reference)
  - [Authentication](#authentication)
  - [Assessments](#assessments)
  - [Portfolio](#portfolio)
  - [Accumulation Risk](#accumulation-risk)
  - [AI Copilot](#ai-copilot)
- [Scoring Methodology](#scoring-methodology)
  - [10-Factor Weighted Model](#10-factor-weighted-model)
  - [Sub-Score Calculations](#sub-score-calculations)
  - [Score Interpretation](#score-interpretation)
- [Scanner Modules](#scanner-modules)
- [Frontend Pages](#frontend-pages)
- [Project Structure](#project-structure)
- [Testing](#testing)
- [Configuration](#configuration)
- [Database Schema](#database-schema)
- [License](#license)

---

## Key Features

**Infrastructure Scanning**
- DNS record analysis (A, AAAA, NS, MX, CNAME) with automatic provider identification
- CDN detection via HTTP response headers and CNAME pattern matching
- Cloud hosting fingerprinting (AWS, Azure, GCP, Cloudflare, Akamai, and 20+ others)
- IP geolocation and geographic concentration analysis

**Security Assessment**
- SSL/TLS certificate validation, cipher strength analysis, deprecated protocol detection
- HTTP security header audit (HSTS, CSP, X-Frame-Options, and 4 more)
- Email authentication analysis — SPF strictness, DMARC policy enforcement, DKIM selector discovery
- Third-party JavaScript supply chain risk with tracker and risky dependency detection
- Domain registration health — WHOIS age, registrar lock, DNSSEC validation

**Risk Scoring**
- 10-factor weighted algorithm (50% infrastructure resilience, 50% security posture)
- Single-point-of-failure detection with critical score penalties
- Historical outage exposure mapping against 10 real-world incidents
- Configurable weights with legacy backward compatibility

**Portfolio Risk Management**
- Provider concentration analysis across insured portfolio
- Correlated risk clustering — find groups of companies sharing infrastructure
- Outage scenario simulation — model "what if AWS goes down for 4 hours?"
- Change detection — track infrastructure drift between assessments

**AI Underwriting Copilot**
- Natural language query interface ("Which clients are most exposed to a Cloudflare outage?")
- Tool-use agent with portfolio search, statistics, risk insights, and outage simulation
- Similar company benchmarking (Jaccard similarity on provider overlap + score proximity)
- Proactive risk intelligence generation per assessment

---

## Architecture

```
┌──────────────────┐     ┌──────────────────┐     ┌──────────────┐
│   React / Vite   │────▶│  FastAPI Backend  │────▶│  PostgreSQL  │
│   Tailwind CSS   │     │   (Python 3.12)   │     │   16-alpine  │
│   Port 3000      │     │   Port 8000       │     │   Port 5432  │
└──────────────────┘     └────────┬─────────┘     └──────────────┘
                                  │
                         ┌────────▼─────────┐     ┌──────────────┐
                         │  Scanner Modules  │     │    Redis     │
                         │  DNS · SSL · WHOIS│     │   7-alpine   │
                         │  Headers · Email  │     │   Port 6379  │
                         │  Supply Chain     │     └──────────────┘
                         └──────────────────┘
```

| Layer     | Technology                                                      |
|-----------|-----------------------------------------------------------------|
| Frontend  | React 18, TypeScript, Tailwind CSS 3.4, React Router 6, Recharts, Lucide icons |
| Backend   | FastAPI, SQLAlchemy 2.0, Pydantic v2, Alembic, dnspython       |
| Database  | PostgreSQL 16 (JSONB for scan data), Redis 7 (task queue)      |
| Auth      | JWT (HS256) via python-jose, bcrypt password hashing           |
| Build     | Vite 5 (frontend), Docker Compose (full stack)                 |

---

## Quick Start

### Docker Compose (recommended)

Prerequisites: [Docker](https://docs.docker.com/get-docker/) and Docker Compose.

```bash
git clone <repo-url> && cd Infrasure-Underwriting

# Start everything — Postgres, Redis, backend, frontend
docker compose up --build

# Or use the Makefile
make up
```

| Service  | URL                          |
|----------|------------------------------|
| Frontend | http://localhost:3000         |
| Backend  | http://localhost:8000         |
| API Docs | http://localhost:8000/docs    |
| ReDoc    | http://localhost:8000/redoc   |

The database tables are auto-created and seeded with demo users on first boot.

### Bare-metal

Prerequisites: Python 3.12+, Node.js 20+, PostgreSQL 16, Redis 7.

```bash
# 1. Set up the backend
cd backend
cp .env.example .env          # Edit DATABASE_URL / SECRET_KEY if needed
pip install -r requirements.txt
python seed.py                 # Creates tables + demo users

# Start the API server
uvicorn app.main:app --reload --port 8000

# 2. Set up the frontend (separate terminal)
cd frontend
npm install
npm run dev                    # Starts on http://localhost:3000
```

The Vite dev server proxies `/api` requests to `http://localhost:8000` automatically.

---

## Demo Credentials

| Role              | Email                          | Password           |
|-------------------|--------------------------------|---------------------|
| Admin             | admin@infrasure.local          | admin123            |
| Underwriter       | underwriter@infrasure.local    | underwriter123      |

---

## API Reference

Base URL: `http://localhost:8000/api/v1`

All endpoints except `/auth/register` and `/auth/login` require a JWT bearer token in the `Authorization` header.

### Authentication

| Method | Endpoint          | Description                                    |
|--------|-------------------|------------------------------------------------|
| POST   | `/auth/register`  | Register a new organization + first admin user |
| POST   | `/auth/login`     | Authenticate and receive a JWT token           |
| GET    | `/auth/me`        | Get the current user's profile                 |
| POST   | `/auth/users`     | Add a team member (admin only)                 |

**Login example:**
```bash
curl -X POST http://localhost:8000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email": "admin@infrasure.local", "password": "admin123"}'
```

Response:
```json
{ "access_token": "eyJhbG...", "token_type": "bearer" }
```

### Assessments

| Method | Endpoint                     | Description                                 |
|--------|------------------------------|---------------------------------------------|
| POST   | `/assessments/`              | Run a new on-demand risk assessment         |
| GET    | `/assessments/`              | List assessments (paginated, filterable)     |
| GET    | `/assessments/{id}`          | Get full assessment details                 |

**Create assessment:**
```bash
curl -X POST http://localhost:8000/api/v1/assessments/ \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"domain": "example.com", "company_name": "Example Corp", "industry": "Technology"}'
```

**Query parameters for list endpoint:**

| Param       | Type   | Default      | Description                              |
|-------------|--------|--------------|------------------------------------------|
| page        | int    | 1            | Page number                              |
| page_size   | int    | 25           | Results per page (max 100)               |
| industry    | string | —            | Filter by industry                       |
| min_score   | float  | —            | Minimum resilience score                 |
| max_score   | float  | —            | Maximum resilience score                 |
| sort_by     | string | created_at   | Sort column (created_at, resilience_score, domain, company_name, industry) |
| sort_order  | string | desc         | Sort direction (asc / desc)              |

### Portfolio

| Method | Endpoint                  | Description                                   |
|--------|---------------------------|-----------------------------------------------|
| GET    | `/portfolio/summary`      | Aggregate risk metrics across all assessments  |
| GET    | `/portfolio/assessments`  | List all portfolio assessments with filtering  |

**Summary response includes:**
- Total assessment count
- Average resilience score
- High / medium / low risk counts
- Top provider concentrations (provider name, count, percentage)

### Accumulation Risk

| Method | Endpoint              | Description                                          |
|--------|-----------------------|------------------------------------------------------|
| GET    | `/risk/concentration` | Provider concentration analysis across portfolio     |
| GET    | `/risk/correlations`  | Find groups of companies sharing infrastructure      |
| POST   | `/risk/simulate`      | Simulate a provider outage and see portfolio impact  |
| GET    | `/risk/summary`       | Full portfolio risk summary                          |

**Outage simulation example:**
```bash
curl -X POST http://localhost:8000/api/v1/risk/simulate \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"provider_name": "AWS", "duration_hours": 4.0}'
```

Response includes: affected companies, sole-provider vs multi-provider breakdown, estimated portfolio impact.

### AI Copilot

| Method | Endpoint                          | Description                              |
|--------|-----------------------------------|------------------------------------------|
| POST   | `/copilot/query`                  | Natural language query about portfolio   |
| GET    | `/copilot/insights/{assessment_id}` | Proactive risk insights for an assessment |

**Query examples:**
```bash
# Natural language portfolio query
curl -X POST http://localhost:8000/api/v1/copilot/query \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"query": "Which companies are most exposed to an AWS outage?"}'
```

The copilot routes queries to internal tools:
- Portfolio search and filtering
- Aggregate statistics
- Similar company matching
- Outage simulation
- Risk insight generation

---

## Scoring Methodology

### 10-Factor Weighted Model

The resilience score is a weighted average of 10 sub-scores, each rated 0–100:

| Category                  | Factor                    | Weight |
|---------------------------|---------------------------|--------|
| **Infrastructure (50%)**  | Dependency Diversity      | 15%    |
|                           | SPOF Risk                 | 15%    |
|                           | Geographic Distribution   | 10%    |
|                           | Historical Outage Exposure| 10%    |
|                           | Routing Health            |  5%    |
| **Security (50%)**        | SSL / TLS                 | 15%    |
|                           | Security Headers          | 10%    |
|                           | Email Security            | 10%    |
|                           | Supply Chain              |  5%    |
|                           | Domain Intelligence       |  5%    |

When extended security scans are not available (e.g., legacy assessments), the system falls back to a 5-factor legacy weighting: Dependency Diversity (30%), SPOF Risk (25%), Geographic Distribution (20%), Historical Outage (15%), Routing Health (10%).

### Sub-Score Calculations

**Dependency Diversity (0–100):** Measures how many unique infrastructure providers a domain uses. Rewards multi-CDN setups, redundant DNS, and cloud diversification. Ideal: 4+ unique providers.

**SPOF Risk (0–100):** Starts at 100 and applies penalties for single points of failure. Critical penalty (-30) for single DNS provider, high penalty (-20) for single CDN/cloud, medium penalty (-10) for no CDN, and geographic concentration penalty (-15) for all IPs in one region.

**Geographic Distribution (0–100):** Based on number of distinct regions detected across A-record IPs. 1 region = 35, 2 regions = 70, 3+ regions = 100.

**Historical Outage Exposure (0–100):** Cross-references detected providers against a catalog of 10 real-world outage incidents. Penalties per incident: minor (-3), moderate (-7), major (-15), catastrophic (-25).

**Routing Health (0–100):** Baseline score plus bonuses for SPF (+15), DMARC (+15), and DNSSEC (+10).

**SSL/TLS (0–100):** Certificate validity, protocol version, cipher strength, deprecated protocol support (TLS 1.0/1.1), and self-signed certificate detection.

**Security Headers (0–100):** Weighted check of 7 HTTP security headers. HSTS and CSP carry the most weight (20 points each), with deep evaluation of policy quality (max-age, includeSubDomains, unsafe-inline, etc.).

**Email Security (0–100):** SPF strictness (0–30), DMARC policy enforcement (0–35), DKIM selector presence (0–20), MX redundancy (0–15).

**Supply Chain (0–100):** External JavaScript dependency count, tracker identification, risky CDN detection (e.g., polyfill.io = critical), SRI hash checking, host diversity.

**Domain Intelligence (0–100):** Domain age (< 90 days = high risk), expiration proximity, registrar lock presence, DNSSEC enablement.

**Final adjustments:**
- Weights are normalized when not all factors are present
- Critical SPOF finding applies a 0.85 multiplier to the final score
- Final score is clamped to 0–100

### Score Interpretation

| Score   | Rating      | Badge Color |
|---------|-------------|-------------|
| 70–100  | Low Risk    | Green       |
| 40–69   | Medium Risk | Yellow      |
| 0–39    | High Risk   | Red         |

---

## Scanner Modules

| Module                     | What It Does                                                             |
|----------------------------|--------------------------------------------------------------------------|
| `dns_scanner.py`           | DNS resolution, CNAME chain analysis, CDN/cloud/DNS provider ID, IP geolocation |
| `ssl_scanner.py`           | TLS handshake, certificate details, cipher strength, deprecated protocol probing |
| `security_headers_scanner.py` | HTTP response header audit with deep HSTS and CSP policy evaluation    |
| `email_security_scanner.py`| SPF record parsing, DMARC policy analysis, DKIM selector enumeration, MX provider ID |
| `supply_chain_scanner.py`  | HTML scraping for external scripts/resources, tracker detection, risky dependency flagging |
| `domain_intel_scanner.py`  | WHOIS TCP lookup, domain age, registrar lock status, DNSSEC validation   |
| `accumulation_risk.py`     | Portfolio-level provider concentration, correlated risk groups, outage simulation |
| `copilot.py`               | Natural language query routing, tool-use agent, risk insight generation  |
| `change_detector.py`       | Assessment diffing — score deltas, provider additions/removals, new SPOF alerts |

---

## Frontend Pages

| Route                   | Page                  | Description                                                    |
|-------------------------|-----------------------|----------------------------------------------------------------|
| `/login`                | Login                 | Email/password authentication                                  |
| `/`                     | Dashboard             | Recent assessments, quick access to new assessment             |
| `/assess`               | New Assessment        | Domain input form with optional company name and industry      |
| `/assessments/{id}`     | Assessment Detail     | Full 10-factor score breakdown, all scanner results, AI insights, copilot |
| `/portfolio`            | Portfolio             | Aggregate stats, risk distribution, provider concentration chart |

---

## Project Structure

```
Infrasure-Underwriting/
├── backend/
│   ├── app/
│   │   ├── api/                   # Route handlers
│   │   │   ├── auth.py            #   Registration, login, profile
│   │   │   ├── assessments.py     #   CRUD for risk assessments
│   │   │   ├── portfolio.py       #   Portfolio summary & listing
│   │   │   ├── risk.py            #   Accumulation risk & simulation
│   │   │   └── copilot.py         #   AI copilot endpoints
│   │   ├── core/                  # Config, database, auth, deps
│   │   │   ├── config.py          #   Pydantic settings (env vars)
│   │   │   ├── database.py        #   SQLAlchemy engine & session
│   │   │   ├── security.py        #   JWT & bcrypt utilities
│   │   │   └── deps.py            #   FastAPI dependencies
│   │   ├── data/                  # Static reference data
│   │   │   ├── providers.py       #   CDN/cloud/DNS identification rules
│   │   │   └── outage_catalog.py  #   10 historical outage incidents
│   │   ├── models/
│   │   │   └── models.py          #   SQLAlchemy ORM models
│   │   ├── schemas/
│   │   │   └── schemas.py         #   Pydantic request/response models
│   │   ├── services/              # Business logic
│   │   │   ├── assessment_runner.py   # Scan orchestrator
│   │   │   ├── scoring_engine.py      # 10-factor scoring algorithm
│   │   │   ├── dns_scanner.py         # DNS & provider identification
│   │   │   ├── ssl_scanner.py         # TLS certificate analysis
│   │   │   ├── security_headers_scanner.py  # HTTP header audit
│   │   │   ├── email_security_scanner.py    # SPF/DMARC/DKIM
│   │   │   ├── supply_chain_scanner.py      # 3rd-party JS risk
│   │   │   ├── domain_intel_scanner.py      # WHOIS & domain health
│   │   │   ├── accumulation_risk.py   # Portfolio systemic risk
│   │   │   ├── copilot.py             # AI assistant logic
│   │   │   └── change_detector.py     # Assessment diff engine
│   │   └── main.py               # FastAPI app entrypoint
│   ├── tests/                     # 88 pytest tests
│   ├── alembic/                   # Database migrations
│   ├── seed.py                    # Demo data seeder
│   ├── requirements.txt
│   ├── Dockerfile
│   └── .env.example
├── frontend/
│   ├── src/
│   │   ├── pages/                 # 5 route pages
│   │   ├── components/            # Layout, ScoreBadge, FindingsTable
│   │   ├── services/api.ts        # Axios API client
│   │   ├── types/index.ts         # TypeScript interfaces
│   │   ├── App.tsx                # Router setup
│   │   └── main.tsx               # React entrypoint
│   ├── package.json
│   ├── vite.config.ts
│   ├── tailwind.config.js
│   └── Dockerfile
├── docker-compose.yml
├── Makefile
└── .gitignore
```

---

## Testing

```bash
# Run all 88 tests
cd backend && python -m pytest tests/ -v

# Or via Make
make test
```

| Test File                   | Tests | Covers                                       |
|-----------------------------|-------|----------------------------------------------|
| `test_scoring_engine.py`    | 24    | Scoring weights, sub-scores, edge cases      |
| `test_dns_scanner.py`       | —     | DNS resolution, provider matching            |
| `test_security_headers.py`  | 12    | HSTS/CSP evaluation, header scanning         |
| `test_email_security.py`    | 10    | SPF/DMARC parsing, composite scoring         |
| `test_supply_chain.py`      | 11    | Script extraction, dependency classification |
| `test_domain_intel.py`      | 7     | WHOIS parsing, date handling                 |
| `test_schema_validation.py` | 14    | Domain/role validation, input sanitization   |
| `test_change_detector.py`   | 8     | Score/provider change detection, alerts      |
| **Total**                   | **88**| **All passing**                              |

---

## Configuration

All settings are configurable via environment variables or a `.env` file in `backend/`.

| Variable                      | Default                                                    | Description                    |
|-------------------------------|------------------------------------------------------------|--------------------------------|
| `DATABASE_URL`                | `postgresql://infrasure:infrasure@localhost:5432/infrasure` | PostgreSQL connection string   |
| `SECRET_KEY`                  | `change-me-in-production-use-openssl-rand-hex-32`          | JWT signing key                |
| `REDIS_URL`                   | `redis://localhost:6379/0`                                 | Redis connection string        |
| `DEBUG`                       | `false`                                                    | Enable debug mode              |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `60`                                                       | JWT token lifetime             |
| `API_RATE_LIMIT_PER_MINUTE`   | `60`                                                       | Per-user rate limit            |
| `RIPE_RIS_API_URL`            | `https://stat.ripe.net/data`                               | RIPE RIS routing data API      |
| `ROUTEVIEWS_URL`              | `http://www.routeviews.org`                                | RouteViews BGP data source     |

---

## Database Schema

```
organizations
├── id (UUID PK)
├── name, tier (starter/enterprise)
├── max_assessments_per_year, assessments_used
└── created_at, updated_at

users
├── id (UUID PK)
├── email (unique, indexed), hashed_password, full_name
├── role (admin/underwriter/portfolio_manager)
├── is_active, organization_id (FK)
└── created_at, last_login

assessments
├── id (UUID PK)
├── domain (indexed), company_name, industry
├── resilience_score (0-100)
├── dependency_diversity_score, spof_risk_score
├── geographic_distribution_score, historical_outage_score
├── routing_health_score
├── infrastructure_data (JSONB — providers, DNS, geo, extended scan results)
├── spof_findings (JSONB), outage_history (JSONB)
├── status (pending/running/completed/failed), error_message
├── organization_id (FK), created_by (FK)
└── created_at, completed_at

provider_profiles
├── id (UUID PK)
├── name (unique), provider_type (cdn/cloud/dns/transit)
├── identification_rules (JSONB), reliability_rating
└── updated_at

outage_events
├── id (UUID PK)
├── title, description, affected_provider, affected_region
├── started_at, ended_at
├── severity (minor/moderate/major/catastrophic)
├── source_url, extra_data (JSONB)
```

---

## Makefile Commands

```
make up        Start all services (Docker Compose)
make down      Stop all services
make logs      Tail logs from all containers
make seed      Re-run database seed
make reset     Drop all tables, recreate, and re-seed
make test      Run 88 backend tests
make backend   Run backend locally (bare-metal)
make frontend  Run frontend locally (bare-metal)
make help      Show available commands
```

---

## License

Proprietary. All rights reserved.
