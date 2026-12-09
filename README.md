# Phishing URL Detector

[![CI / Security](https://github.com/wsaronam/phishing-detector/actions/workflows/security.yml/badge.svg)](https://github.com/wsaronam/phishing-detector/actions/workflows/security.yml)

Paste a link and find out whether it looks like phishing, **and why**. Every verdict
comes with a plain-English reason for each check, so you can see how the result was reached.

**Live demo:** https://phishing-detector-lyart.vercel.app/

![A scan of login.paypal.secure-verify.top: 75/100, High Risk. The brand "paypal" appears in the subdomain, but the real domain is secure-verify.top](docs/screenshot.png)

## Contents

- [How it works](#how-it-works)
- [Architecture](#architecture)
- [Security design](#security-design)
- [Testing and CI](#testing-and-ci)
- [Limitations](#limitations)
- [Running it locally](#running-it-locally)

## How it works

Each URL goes through five independent checks (**signals**). Every signal that fires adds
its points to the risk score, which is capped at 100.

| Signal | Points | What it looks for |
|---|---:|---|
| Brand impersonation | 50 | A look-alike of a well-known brand (`paypa1.com`), the real brand name on an unusual ending (`paypal.tk`), or a brand hidden in a subdomain (`paypal.com.account-check.xyz`) |
| IP-based URL | 40 | A raw IP address instead of a domain name (`http://192.168.4.20/login`) |
| Newly registered domain | 30 | A domain less than 90 days old, according to WHOIS |
| Suspicious domain ending | 25 | Endings that are cheap and widely abused, such as `.tk` or `.top` |
| Link shortener | 15 | Services like `bit.ly` that hide the real destination |

| Score | Verdict |
|---|---|
| 0–29 | Low risk |
| 30–59 | Medium risk: one strong warning sign |
| 60–100 | High risk: several warning signs together |

**Why points add up instead of being averaged.** An earlier version divided by the total
of all weights. A URL can't be an IP address *and* a brand look-alike at the same time, so
that total could never be reached, and a single strong finding was reported as "low
risk". With additive scoring, one strong signal reaches Medium on its own, and adding a
new signal doesn't quietly lower every existing score.

**Reading domains correctly.** Domains are split with the
[Public Suffix List](https://publicsuffix.org/) (via `tldextract`), the same list browsers
use, so `paypal.co.uk` is understood as "paypal" on the ending "co.uk", and in
`login.paypal.secure-verify.top` the part the attacker controls is `secure-verify.top`.
The list bundled with the package is used, so the server never downloads it at runtime.

Examples, which are also automated tests:

| URL | Score | Verdict |
|---|---:|---|
| `www.paypal.com` | 0 | Low |
| `www.paypal.co.uk` | 0 | Low |
| `paypa1.com/login` | 50 | Medium |
| `paypal.tk` | 75 | High |
| `login.paypal.secure-verify.top` | 75 | High |

## Architecture

```
Browser (React + Vite, hosted on Vercel)
   │  HTTPS, JSON, X-Client-Id header
   ▼
FastAPI (Docker container on Render)
   ├─ validation: Pydantic models normalize and check every URL
   ├─ abuse protection: rate limiting, private per-visitor history
   ├─ scanner: runs every signal and adds up the score
   │     signals/  tld · ip_url · typosquatting · url_shortener · domain_age
   └─ SQLAlchemy → SQLite (scan history)
```

```
backend/
  app/
    api/        routes, rate limiting, visitor ownership
    models/     request/response schemas (Pydantic) and database tables (SQLAlchemy)
    services/   scanner: runs the signals and calculates the verdict
    signals/    one file per check, all sharing the Signal base class
  tests/        pytest suite
frontend/
  src/
    components/ form, score, signal list, history
    services/   API client and the anonymous visitor ID
```

**Adding a check** means writing one class that extends `Signal`, with a `name`, a
`weight` and an `analyze(url)` method, and adding it to `SIGNALS` in
`services/scanner.py`. Nothing else changes.

## Security design

This is a public tool that accepts untrusted input from anyone, so it's built defensively.

**Input validation**
- URLs are normalized at the edge: whitespace trimmed, `http://` added if missing, a
  2,048-character limit, and only `http`/`https` accepted. Links such as
  `javascript:alert(1)`, `data:` or `file:` are rejected before any check runs.

**Private history without accounts**
- Each browser creates a random 256-bit ID (`crypto.getRandomValues`) and sends it in an
  `X-Client-Id` header.
- The server stores only a **SHA-256 hash** of that ID, so the database never holds
  anything that could be replayed.
- Every query filters by that hash. Deleting someone else's scan returns **404, not
  403**, so the API doesn't even confirm that the scan exists.

**Abuse protection**
- A sliding-window rate limit: 10 scans per visitor per minute, and 60 in total, because
  each scan triggers an outbound WHOIS lookup. Over-limit requests get `429` with a
  `Retry-After` header.
- Visitors are limited by IP address, not by the client ID, which anyone can change.
  Behind a proxy, the real IP is read from a header only if that header is explicitly
  configured as trusted; otherwise a client could fake it.
- WHOIS lookups run in a worker thread with a 5-second timeout, so one slow lookup
  can't block the server.

**Least privilege**
- CORS allows only the configured frontend origin, only `GET`/`POST`/`DELETE`, and only
  the two headers the app uses. The origin comes from an environment variable, and if it
  isn't set the API rejects other sites by default.
- The Docker image runs as a non-root user and contains only runtime dependencies; test
  tools live in `requirements-dev.txt`.
- CI workflows run with read-only permissions by default.

## Testing and CI

97 automated tests (pytest) cover the signals, scoring thresholds, URL validation, history
privacy, rate limiting and CORS. Many were written before the fix they test, starting from
a real bug: for example, `okay.com` was once flagged as an eBay look-alike.

Every push and pull request runs this pipeline:

| Check | Tool | What it catches |
|---|---|---|
| Unit tests + coverage | pytest | Broken detection, scoring or security logic |
| Static analysis (SAST) | Bandit | Insecure Python code patterns |
| Dependency scan | pip-audit, npm audit | Packages with known vulnerabilities |
| Lint + build | ESLint, Vite | Frontend bugs such as misused React hooks |
| Secrets detection | Gitleaks | Keys or passwords anywhere in git history |
| Container scan | Trivy | Vulnerabilities in the Docker image |

Dependabot proposes weekly updates, and the pipeline re-runs every Monday to catch newly
disclosed vulnerabilities in dependencies that haven't changed.

- Trivy runs from a pinned CLI image instead of `aquasecurity/trivy-action`, whose version
  tags were hijacked in a March 2026 supply-chain attack (CVE-2026-33634).
- **What it caught:** the first run flagged 4 high-severity vulnerabilities in frontend
  dependencies (including axios) and 9 broken unit tests, all fixed before merging.

## Limitations

A heuristic tool should be honest about where it can be wrong:

- **It's a heuristic, not a blocklist.** It doesn't check threat-intelligence feeds such
  as Google Safe Browsing, and it never visits the page, so a well-crafted phishing link on
  an old, ordinary-looking domain can score low.
- **"Unusual ending" is a rule of thumb.** `paypal.xyz` is flagged even if PayPal
  registered it one day.
- **Edit distance doesn't know words.** A legitimate domain that's one letter from a brand
  (`apply.com` vs. "apple") can be flagged. Short brands use a stricter limit to reduce this.
- **Non-Latin look-alikes aren't detected.** `pаypal` with a Cyrillic "а" needs Unicode
  confusables detection.
- **The brand list is small** (15 brands) and lives in code.
- **WHOIS is unreliable.** Many registries hide or rate-limit it; when the age can't be
  found, that check adds no points.
- **The rate limiter is in memory.** That's correct for one server instance; running
  several would need a shared store such as Redis.
- **History is temporary on the free hosting plan.** SQLite is written to the
  container's disk, which Render's free plan wipes on redeploy.
- **The client ID works like a password.** Anyone who copies it from a browser's storage
  can see that browser's history. That's acceptable for anonymous scan history, but not
  for anything sensitive.

**Possible next steps:** Safe Browsing lookups, confusables detection, a configurable
brand list, Postgres for lasting history, and Redis-backed rate limiting.

## Running it locally

Requirements: Python 3.12 and Node.js 22.

**Backend** (http://127.0.0.1:8000, interactive API docs at `/docs`)

```bash
cd backend
python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
uvicorn app.main:app --reload
```

**Frontend** (http://localhost:5173), in a second terminal

```bash
cd frontend
npm ci
npm run dev
```

**Tests and lint**

```bash
cd backend && pytest
cd frontend && npm run lint
```

### Configuration

Set these as environment variables (in production, in the hosting dashboard). None of
them are secrets, and the defaults work for local development.

| Variable | Where | Default | Purpose |
|---|---|---|---|
| `ALLOWED_ORIGINS` | backend | `http://localhost:5173` | Comma-separated frontend origins allowed by CORS |
| `CLIENT_IP_HEADER` | backend | not set | Trusted header containing the visitor's real IP (`cf-connecting-ip` on Render). Leave unset unless a proxy you control sets it |
| `VITE_API_URL` | frontend (build time) | `http://127.0.0.1:8000` | URL of the backend |
