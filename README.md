# OSINT Toolkit

A security intelligence workspace: domain reconnaissance, image forensics, web security audits and network tooling in one web app, with live streaming scans, saved history and PDF reports.

**[Live demo](https://osint-toolkit-e5q9.onrender.com)** (free hosting: the first load can take about a minute while the server wakes up)

> **Authorized use only.** Scan only systems you own or have written permission to test.

## Features

| Area | Tools |
|---|---|
| Reconnaissance | Domain footprint (WHOIS, DNS, subdomains, emails, TLS, headers, JS secrets, ports, Shodan), username hunt across 27 platforms |
| Forensics | EXIF/GPS extraction, steganography detection, perceptual hashes + VirusTotal |
| Web security | TLS & security-header grading, JavaScript secret scanner, phishing URL detector |
| Network | Port scanner, IP intelligence (proxy/VPN/datacenter), CVE lookup (NVD) |
| Credentials | Password analyzer with HIBP k-anonymity check, hash identifier & cracker |
| Utilities | QR code generator / safe decoder |

**Workspace:** smart search (paste a domain, IP, URL, hash or username), Ctrl+K command palette, four themes (Midnight, Terminal, Daylight, Aurora), scan history you can reopen, PDF reports, JSON export.

## Architecture

- **Flask** app (`app.py`, `auth.py`), SQLAlchemy models (`models.py`), config (`config.py`).
- **Scans are background jobs** (`jobs.py`): `POST /api/osint/scan` queues the job and returns `202` with a `scan_id`. Module results are written to the database as they finish, and `GET /api/osint/scan/<id>/stream` streams progress over SSE. Scans survive closed tabs and can be served by any worker.
- **Auth:** JWTs in httpOnly, SameSite=Lax cookies with CSRF double-submit; 30-minute access tokens with silent refresh; revocation list stored in the database; password change/reset signs out every session.
- **SSRF protection** (`utils/net.py`): every hostname is resolved and all addresses must be public; HTTP redirects are followed manually and re-checked on each hop; port scans connect to the vetted IP.
- **Security headers:** strict CSP (no inline scripts), frame denial, HSTS in production.

## Quick start (development)

```bash
python -m venv venv
venv/Scripts/activate            # Windows  (source venv/bin/activate on macOS/Linux)
pip install -r requirements-dev.txt
python app.py                    # http://127.0.0.1:5000
```

Without a `.env`, development mode generates secrets into `instance/dev_secrets.json` and uses SQLite at `instance/osint_toolkit.db`. Verification and reset emails are printed to the console until SMTP is configured.

Run the tests:

```bash
pytest
```

## Production

Copy `.env.example` to `.env` and set at least `APP_ENV=production`, `SECRET_KEY`, `JWT_SECRET_KEY`, `ENCRYPTION_KEY` and `DATABASE_URL`. In production the app refuses to start without them.

**Docker Compose** (app + PostgreSQL + Redis):

```bash
docker compose up --build
```

**Render + Neon (free):** `render.yaml` sets up the web service.

1. Create a free [Neon](https://neon.com) project in Singapore and copy the direct (not pooled) connection string.
2. In Render, choose **New > Blueprint**, pick this repository, and paste `DATABASE_URL`, `SECRET_KEY`, `JWT_SECRET_KEY` and `ENCRYPTION_KEY` when asked. `.env.example` shows how to generate the keys.

The free service sleeps after 15 quiet minutes and takes about a minute to wake. Render's free plan blocks SMTP ports 25, 465 and 587, so emails are written to the server log. Port scanning is off and each user gets 5 domain scans a day.

**Railway / Render / Fly:** deploy the Dockerfile (or the `Procfile`), add PostgreSQL and Redis add-ons, set the variables from `.env.example`, and set `TRUST_PROXY=1`.

> Serverless platforms such as Vercel are not a good fit: scans run for minutes, use background threads and raw sockets, and need a persistent database.

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | PostgreSQL connection string (required in production) |
| `REDIS_URL` | Shared rate-limit storage across workers and restarts |
| `DAILY_SCAN_QUOTA` | Domain scans per user per 24 h (default 50) |
| `ENABLE_PORT_SCAN` | `false` turns port scanning off, for public sites (default `true`) |
| `STALE_SCAN_MINUTES` | Mark unfinished scans older than this as interrupted at startup (default 60) |
| `REQUIRE_EMAIL_VERIFICATION` | Block server-side tools until the email is confirmed |
| `SMTP_*` | Outgoing mail for verification and password reset |
| `SENTRY_DSN` | Error monitoring |
| `PUBLIC_BASE_URL` | Used to build links in emails |

`GET /healthz` reports database health for load balancers.

## CLI

`main.py` offers a terminal version of the domain footprint:

```bash
python main.py --domain example.com --modules whois,dns,subdomains
```

## Author

Rohan Raj · [GitHub](https://github.com/Rohan-1854) · [LinkedIn](https://linkedin.com/in/rohan-raj-4b8438291)
