from app.core.auditor import run_audit

def test_auditor_perfect_score():
    raw_data = {
        "request_id": "perfect-id",
        "url": "https://example.com",
        "cached": False,
        "latency_ms": 100,
        "status_code": 200,
        "raw_performance": {
            "response_time_ms": 100,      # < 300ms (no deduction)
            "page_size_bytes": 10240,     # < 500KB (no deduction)
            "redirect_count": 0,          # 0 (no deduction)
            "is_compressed": True,        # True (no deduction)
            "compression_type": "gzip"
        },
        "raw_security": {
            "is_https": True,             # HTTPS (no deduction)
            "ssl": {
                "valid": True,
                "issuer": "Let's Encrypt",
                "days_remaining": 60      # > 30d (no deduction)
            },
            "headers": {
                "strict_transport_security": True,
                "content_security_policy": True,
                "x_frame_options": True,
                "x_content_type_options": True,
                "referrer_policy": True,
                "permissions_policy": True
            }
        },
        "raw_seo": {
            "title": "A Great Site",      # Present (no deduction)
            "description": "Awesome site", # Present (no deduction)
            "canonical_url": "https://example.com/", # Present (no deduction)
            "h1_count": 1,                # 1 H1 (no deduction)
            "images_missing_alt": 0,      # 0 missing (no deduction)
            "meta_robots": "index, follow", # Present (no deduction)
            "og_tags": {"title": "OG Title", "description": "OG Desc", "image": None},
            "twitter_card": {"title": "Tw Title", "description": "Tw Desc", "image": None}
        }
    }

    result = run_audit(raw_data)
    assert result["performance"]["score"] == 100
    assert result["security"]["score"] == 100
    assert result["seo"]["score"] == 100
    assert result["health_score"] == 100
    assert len(result["recommendations"]) == 0


def test_auditor_deductions_and_recommendations():
    raw_data = {
        "request_id": "imperfect-id",
        "url": "http://unsafe-http.com",   # Not HTTPS (-25 sec)
        "cached": False,
        "latency_ms": 1200,
        "status_code": 200,
        "raw_performance": {
            "response_time_ms": 1200,     # > 800ms (-30 perf)
            "page_size_bytes": 1500000,   # > 1MB (-25 perf)
            "redirect_count": 2,          # 2 redirects (-20 perf)
            "is_compressed": False,       # Not compressed (-15 perf)
            "compression_type": "none"
        },
        "raw_security": {
            "is_https": False,
            "ssl": {
                "valid": False,
                "issuer": "None",
                "days_remaining": 0
            },
            "headers": {
                "strict_transport_security": False, # Missing HSTS (-15 sec)
                "content_security_policy": False,   # Missing CSP (-15 sec)
                "x_frame_options": False,           # Missing X-Frame (-10 sec)
                "x_content_type_options": False,     # Missing X-Content-Type (-10 sec)
                "referrer_policy": False,           # Missing Referrer (-5 sec)
                "permissions_policy": False         # Missing Permissions (-5 sec)
            }
        },
        "raw_seo": {
            "title": "",                  # Missing (-15 SEO)
            "description": "",            # Missing (-15 SEO)
            "canonical_url": "",          # Missing (-10 SEO)
            "h1_count": 3,                # Multiple H1s (-15 SEO)
            "images_missing_alt": 2,      # 2 images missing alt (-10 SEO)
            "meta_robots": "",            # Missing (-10 SEO)
            "og_tags": {"title": None, "description": None, "image": None}, # Missing og/twitter (-10 SEO)
            "twitter_card": {"title": None, "description": None, "image": None}
        }
    }

    result = run_audit(raw_data)
    
    # Perf Score: 100 - 30 (latency) - 25 (size) - 20 (redirects) - 15 (compression) = 10
    assert result["performance"]["score"] == 10
    
    # Security Score: 100 - 25 (HTTP) - 15 (HSTS) - 15 (CSP) - 10 (XFrame) - 10 (ContentType) - 5 (Referrer) - 5 (Permissions) = 15
    assert result["security"]["score"] == 15
    
    # SEO Score: 100 - 15 (title) - 15 (desc) - 10 (canonical) - 10 (robots) - 10 (social) - 15 (H1) - 10 (alt) = 15
    assert result["seo"]["score"] == 15
    
    # Health: (10 + 15 + 15) / 3 = 13.33 -> 13
    assert result["health_score"] == 13

    # Confirm list of suggestions generated is populated
    assert len(result["recommendations"]) > 0
    assert any("HTTPS" in rec for rec in result["recommendations"])
    assert any("Gzip" in rec for rec in result["recommendations"])
    assert any("title" in rec for rec in result["recommendations"])
