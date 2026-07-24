import pytest
from unittest.mock import patch
from app.config import settings

@pytest.mark.asyncio
async def test_health_endpoint(client):
    response = await client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["checks"]["redis"] == "connected"


@pytest.mark.asyncio
async def test_pulse_invalid_url(client):
    response = await client.post("/v1/pulse", json={"url": "ftp://google.com"})
    assert response.status_code == 422
    assert "URL scheme must be http or https" in response.json()["details"][0]["message"]


@pytest.mark.asyncio
async def test_pulse_ssrf_blocking(client):
    response = await client.post("/v1/pulse", json={"url": "http://127.0.0.1/admin"})
    assert response.status_code == 422
    assert "Target IP 127.0.0.1 is in a private or restricted range" in response.json()["detail"]


@pytest.mark.asyncio
async def test_pulse_success_and_cache_cycle(client):
    target_url = "https://google.com"

    mock_raw_fetch_result = (200, {
        "request_id": "test-req-id",
        "url": target_url,
        "cached": False,
        "latency_ms": 150,
        "status_code": 200,
        "raw_performance": {
            "response_time_ms": 150,
            "page_size_bytes": 1024,
            "redirect_count": 0,
            "is_compressed": True,
            "compression_type": "gzip"
        },
        "raw_security": {
            "is_https": True,
            "ssl": {
                "valid": True,
                "issuer": "Google Trust Services",
                "days_remaining": 90
            },
            "headers": {
                "strict_transport_security": True,
                "content_security_policy": False,
                "x_frame_options": True,
                "x_content_type_options": True,
                "referrer_policy": True,
                "permissions_policy": False
            }
        },
        "raw_seo": {
            "title": "Google",
            "description": "Search engine",
            "canonical_url": "https://google.com/",
            "h1_count": 1,
            "images_missing_alt": 0,
            "meta_robots": "index, follow",
            "og_tags": {"title": "Google", "description": "Google OG", "image": None},
            "twitter_card": {"title": "Google", "description": "Google Twitter", "image": None}
        }
    })

    # Patch fetch_and_audit to return our mock raw result
    with patch("app.api.endpoints.fetch_and_audit", return_value=mock_raw_fetch_result) as mock_fetch:
        # First call: Cache Miss
        response = await client.post("/v1/pulse", json={"url": target_url})
        assert response.status_code == 200
        data = response.json()
        assert data["cached"] is False
        assert data["health_score"] > 0
        assert data["seo"]["title"] == "Google"
        assert data["performance"]["is_compressed"] is True
        assert data["security"]["headers"]["content_security_policy"] is False
        # recommendations should contain warning about missing CSP header
        assert any("Content-Security-Policy" in rec for rec in data["recommendations"])
        assert mock_fetch.call_count == 1

        # Second call: Cache Hit
        response2 = await client.post("/v1/pulse", json={"url": target_url})
        assert response2.status_code == 200
        data2 = response2.json()
        assert data2["cached"] is True
        assert mock_fetch.call_count == 1

        # Third call: Cache Bypass
        response3 = await client.post("/v1/pulse", json={"url": target_url, "bypass_cache": True})
        assert response3.status_code == 200
        data3 = response3.json()
        assert data3["cached"] is False
        assert mock_fetch.call_count == 2


@pytest.mark.asyncio
async def test_pulse_rate_limiting(client):
    target_url = "https://google.com"
    mock_raw_result = (200, {
        "request_id": "req-id", "url": target_url, "cached": False, "latency_ms": 5, "status_code": 200,
        "raw_performance": {
            "response_time_ms": 5, "page_size_bytes": 10, "redirect_count": 0,
            "is_compressed": False, "compression_type": "none"
        },
        "raw_security": {
            "is_https": True,
            "ssl": {"valid": False, "issuer": "None", "days_remaining": 0},
            "headers": {
                "strict_transport_security": False, "content_security_policy": False,
                "x_frame_options": False, "x_content_type_options": False,
                "referrer_policy": False, "permissions_policy": False
            }
        },
        "raw_seo": {
            "title": "", "description": "", "canonical_url": "", "h1_count": 0, "images_missing_alt": 0, "meta_robots": "",
            "og_tags": {"title": None, "description": None, "image": None},
            "twitter_card": {"title": None, "description": None, "image": None}
        }
    })

    # Set rate limit burst to 3 for testing
    settings.RATE_LIMIT_BURST = 3

    with patch("app.api.endpoints.fetch_and_audit", return_value=mock_raw_result):
        # 1st request - OK
        r1 = await client.post("/v1/pulse", json={"url": target_url})
        assert r1.status_code == 200
        
        # 2nd request - OK
        r2 = await client.post("/v1/pulse", json={"url": target_url})
        assert r2.status_code == 200
        
        # 3rd request - OK
        r3 = await client.post("/v1/pulse", json={"url": target_url})
        assert r3.status_code == 200

        # 4th request - Rate limited (429)
        r4 = await client.post("/v1/pulse", json={"url": target_url})
        assert r4.status_code == 429
        assert "Rate limit exceeded" in r4.json()["detail"]
