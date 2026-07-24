# PagePulse AI 🚀

PagePulse AI is a high-performance, production-grade website auditing and web vitals inspection SaaS engine built in Python 3.11 with FastAPI. It performs secure crawls on public target URLs to evaluate **Performance**, **Security**, and **SEO**, outputting a consolidated **Health Score** and structured, actionable recommendations.

---

## 🏗️ System Architecture & Egress Data Flow

PagePulse AI is built with an isolated egress architecture. Every outbound query goes through strict safety checks to prevent resource leaks and attacks:

```
[ Client Browser UI ]
         │
         ▼ (HTTP POST /v1/pulse)
┌────────────────────────────────────────────────────────┐
│ FastAPI Router & Middlewares                           │
│  ├── Request ID Injection                              │
│  ├── Client Rate Limiter (Redis Sliding Window Log)   │
│  └── Outbound Concurrency Limiter (asyncio.Semaphore)  │
└──────────────────┬─────────────────────────────────────┘
                   │ (Cache Check)
                   ▼
       ┌────────────────────────┐
       │ Redis Cache Storage    ├──[Cache Hit: Returns Cached JSON (0ms)]
       └───────────┬────────────┘
                   │ (Cache Miss)
                   ▼
┌────────────────────────────────────────────────────────┐
│ Egress Verification Pipeline                           │
│  ├── 1. URL Protocol Validation (Only HTTP/HTTPS)      │
│  ├── 2. Custom DNS Resolver Hook (Prevent SSRF)        │
│  │     └── Blocks loopbacks, private IPs, AWS metadata │
│  └── 3. Chunked Stream Fetcher (2MB download limit)    │
└──────────────────┬─────────────────────────────────────┘
                   │ (Outbound GET request)
                   ▼
        [ Target External Web Server ]
                   │
                   ▼ (Response Stream)
┌────────────────────────────────────────────────────────┐
│ Analytical Engine                                      │
│  ├── HTML Element Scraping (Title, OG, Alt, Robots)    │
│  ├── SSL Expiration & Verification Check              │
│  └── Audit Computation (Scores deductions & tips)      │
└──────────────────┬─────────────────────────────────────┘
                   │ (Store Cache)
                   ▼
        [ Return PulseResponse ]
```

---

## ✨ Core Engineering Features

### 🛡️ Production-Grade SSRF Defense
Rather than using basic hostname validation, PagePulse implements a custom HTTPCore network backend. Before opening any outbound TCP socket, it runs asynchronous DNS lookups on the target domain. It verifies all resolved IP addresses against a blocklist of:
*   Loopback addresses (`127.0.0.0/8`, `::1`)
*   RFC 1918 Private subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
*   Link-local addresses (`169.254.0.0/16` - AWS/metadata spaces)
*   Multicast and reserved addresses.

This design blocks **TOCTOU (Time of Check to Time of Use) DNS rebinding** attacks.

### ⚡ Outbound Connection Semaphore
To prevent socket and file descriptor exhaustion from queries hanging on slow targets, PagePulse encapsulates egress fetches within an `asyncio.Semaphore`. If the outbound capacity (default 10) is saturated, client requests are queued and eventually fail-fast with a `503 Service Unavailable` status rather than locking the host operating system.

### ⏱️ Atomic sliding window Rate Limiting
Client requests are rate-limited on a per-client identifier basis (validated via `X-Client-ID` header, falling back to IP). Using a Redis Pipeline, client timestamps are recorded in a sliding-window sorted set (`zset`). Pruning expired timestamps, logging query counts, and updating expirations are conducted in a single atomic transaction block.

### 🔌 Cache Offline Resilience
Caching is built on Redis with an offline fail-safe policy. If the Redis server experiences connectivity issues or goes offline, PagePulse catches exceptions internally, bypassing cache stores and rate limits to continue serving live website audits seamlessly.

---

## 📄 API Contract Specifications

### `POST /v1/pulse`
Audits a public URL destination.

*   **Request Headers:**
    *   `X-Client-ID`: `string` (used for rate limit identification).
*   **Request JSON Schema:**
    ```json
    {
      "url": "https://example.com",
      "timeout_ms": 4000,
      "bypass_cache": false
    }
    ```

*   **Response JSON Schema:**
    ```json
    {
      "request_id": "c0556272-8f92-498c-85a4-569d300ad8c4",
      "url": "https://example.com",
      "cached": false,
      "latency_ms": 234,
      "status_code": 200,
      "health_score": 88,
      "performance": {
        "score": 90,
        "response_time_ms": 234,
        "page_size_bytes": 10240,
        "redirect_count": 0,
        "is_compressed": true,
        "compression_type": "gzip"
      },
      "security": {
        "score": 85,
        "ssl": {
          "valid": true,
          "issuer": "Let's Encrypt",
          "days_remaining": 54
        },
        "headers": {
          "strict_transport_security": true,
          "content_security_policy": false,
          "x_frame_options": true,
          "x_content_type_options": true,
          "referrer_policy": true,
          "permissions_policy": false
        }
      },
      "seo": {
        "score": 90,
        "title": "Example Domain",
        "description": "This domain is for use in illustrative examples.",
        "canonical_url": "https://example.com/",
        "h1_count": 1,
        "images_missing_alt": 0,
        "meta_robots": "index, follow",
        "og_tags": {
          "title": "Example Domain",
          "description": "OG description",
          "image": "https://example.com/og.png"
        },
        "twitter_card": {
          "title": "Example Domain",
          "description": "Twitter description",
          "image": "https://example.com/twitter.png"
        }
      },
      "recommendations": [
        "Configure missing Content-Security-Policy (CSP) header to protect against XSS.",
        "Configure missing Permissions-Policy header to control browser features."
      ]
    }
    ```

---

## 🛠️ Getting Started & Local Development

### Prerequisites
*   Docker & Docker Compose

### Starting the Server
Spin up the backend stack (FastAPI web server + Redis cache container) in one command:
```bash
docker compose up --build
```
The server will boot and serve the Single Page App at: **`http://localhost:8080`**.
The interactive OpenAPI documentation is available at: **`http://localhost:8080/docs`**.

### Running Verification Tests
Execute the automated test suite locally in your Python environment:
```bash
# Setup virtual environment and dependencies
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Run pytest
PYTHONPATH=. pytest -v
```
All tests should pass.

---

## 🤖 AI Usage

AI tools were used to assist with brainstorming, debugging, improving code quality, generating documentation, and refining the project structure. All architectural decisions, feature implementation, testing, and final integration were reviewed, understood, and completed by me.
