from typing import Dict, Any, List

def run_audit(raw_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Evaluates raw crawled attributes, executes metric deductions, computes scores,
    and returns a structured audit dictionary matching PulseResponse specifications.
    """
    request_id = raw_data["request_id"]
    url = raw_data["url"]
    cached = raw_data["cached"]
    latency_ms = raw_data["latency_ms"]
    status_code = raw_data["status_code"]

    raw_perf = raw_data["raw_performance"]
    raw_sec = raw_data["raw_security"]
    raw_seo = raw_data["raw_seo"]

    recommendations: List[str] = []

    # --- 1. Calculate Performance Audit ---
    perf_score = 100
    perf_time = raw_perf["response_time_ms"]
    perf_size = raw_perf["page_size_bytes"]
    redirects = raw_perf["redirect_count"]
    compressed = raw_perf["is_compressed"]

    # Latency deductions
    if perf_time > 1500:
        perf_score -= 50
        recommendations.append(f"Improve server response time to reduce loading latency (currently {perf_time}ms).")
    elif perf_time > 800:
        perf_score -= 30
        recommendations.append(f"Slow initial response detected (currently {perf_time}ms). Optimize database queries or app servers.")
    elif perf_time > 300:
        perf_score -= 15
        recommendations.append(f"Optimize backend systems or add caching to reduce latency below 300ms (currently {perf_time}ms).")

    # Size deductions
    size_kb = int(perf_size / 1024)
    if perf_size > 2097152: # 2MB
        perf_score -= 40
        recommendations.append(f"Drastically reduce page weight (currently {size_kb} KB). Compress image assets and bundle scripts.")
    elif perf_size > 1048576: # 1MB
        perf_score -= 25
        recommendations.append(f"Large page weight detected ({size_kb} KB). Optimize media assets to speed up load times.")
    elif perf_size > 512000: # 500KB
        perf_score -= 10
        recommendations.append(f"Consider minifying CSS/JS and compressing images (currently {size_kb} KB).")

    # Redirect deductions
    if redirects > 0:
        perf_score -= (redirects * 10)
        recommendations.append("Avoid landing page redirect chains to prevent connection latency overhead.")

    # Compression deductions
    if not compressed:
        perf_score -= 15
        recommendations.append("Enable Gzip or Brotli compression on your web server to shrink payload sizes.")

    perf_score = max(0, perf_score)

    performance_audit = {
        "score": perf_score,
        "response_time_ms": perf_time,
        "page_size_bytes": perf_size,
        "redirect_count": redirects,
        "is_compressed": compressed,
        "compression_type": raw_perf["compression_type"]
    }

    # --- 2. Calculate Security Audit ---
    sec_score = 100
    is_https = raw_sec["is_https"]
    ssl = raw_sec["ssl"]
    headers = raw_sec["headers"]

    # Protocol deductions
    if not is_https:
        sec_score -= 25
        recommendations.append("Serve your website exclusively over HTTPS to encrypt user transactions and traffic.")

    # SSL certificate deductions
    if ssl["valid"]:
        days = ssl["days_remaining"]
        if days < 7:
            sec_score -= 15
            recommendations.append(f"Critical: Renew your SSL certificate soon. It expires in only {days} days.")
        elif days < 30:
            recommendations.append(f"Note: Your SSL certificate expires in {days} days. Plan for renewal.")
    else:
        # If it's HTTPS but invalid SSL, or HTTP
        if is_https:
            sec_score -= 15
            recommendations.append("SSL certificate is invalid or self-signed. Replace it with a trusted authority cert.")

    # Header deductions
    if not headers["strict_transport_security"]:
        sec_score -= 15
        recommendations.append("Configure Strict-Transport-Security (HSTS) header to force browsers to use secure HTTPS paths.")
    if not headers["content_security_policy"]:
        sec_score -= 15
        recommendations.append("Implement a Content-Security-Policy (CSP) header to protect against Cross-Site Scripting (XSS) injections.")
    if not headers["x_frame_options"]:
        sec_score -= 10
        recommendations.append("Configure X-Frame-Options or CSP frame-ancestors to prevent clickjacking attacks.")
    if not headers["x_content_type_options"]:
        sec_score -= 10
        recommendations.append("Configure X-Content-Type-Options: nosniff header to block browser MIME type sniffing.")
    if not headers["referrer_policy"]:
        sec_score -= 5
        recommendations.append("Implement a Referrer-Policy header to control referrer data leaked in outbound link actions.")
    if not headers["permissions_policy"]:
        sec_score -= 5
        recommendations.append("Implement a Permissions-Policy header to disable unused device capabilities (e.g. camera, GPS).")

    sec_score = max(0, sec_score)

    security_audit = {
        "score": sec_score,
        "ssl": ssl,
        "headers": headers
    }

    # --- 3. Calculate SEO Audit ---
    seo_score = 100
    seo_title = raw_seo["title"]
    seo_desc = raw_seo["description"]
    canonical = raw_seo["canonical_url"]
    robots = raw_seo["meta_robots"]
    h1_count = raw_seo["h1_count"]
    missing_alt = raw_seo["images_missing_alt"]
    og = raw_seo["og_tags"]
    tw = raw_seo["twitter_card"]

    # Basic tag checks
    if not seo_title:
        seo_score -= 15
        recommendations.append("Add a descriptive <title> tag to help search engines catalog and show page content.")
    if not seo_desc:
        seo_score -= 15
        recommendations.append("Add a meta description tag to build clean search snippets and improve click-through rates (CTR).")
    if not canonical:
        seo_score -= 10
        recommendations.append("Add a rel='canonical' link tag to specify primary indexing paths and prevent duplication issues.")
    if not robots:
        seo_score -= 10
        recommendations.append("Add a meta name='robots' tag to direct indexing behavior clearly (e.g. 'index, follow').")

    # OG and Twitter card presence check
    has_og = bool(og["title"] or og["description"])
    has_tw = bool(tw["title"] or tw["description"])
    if not has_og and not has_tw:
        seo_score -= 10
        recommendations.append("Add OpenGraph and Twitter card meta tags to create clean card previews when shared on social channels.")

    # H1 structure checks
    if h1_count == 0:
        seo_score -= 15
        recommendations.append("Missing primary H1 tag. Incorporate exactly one <h1> to indicate page topic.")
    elif h1_count > 1:
        seo_score -= 15
        recommendations.append(f"Multiple H1 tags found ({h1_count}). Limit pages to exactly one <h1> to preserve structural SEO.")

    # Image alt checklists
    if missing_alt > 0:
        alt_deduction = min(15, missing_alt * 5)
        seo_score -= alt_deduction
        recommendations.append(f"Add alt attributes to the {missing_alt} image tags missing descriptions to support accessibility.")

    seo_score = max(0, seo_score)

    seo_audit = {
        "score": seo_score,
        "title": seo_title,
        "description": seo_desc,
        "canonical_url": canonical,
        "h1_count": h1_count,
        "images_missing_alt": missing_alt,
        "meta_robots": robots,
        "og_tags": og,
        "twitter_card": tw
    }

    # --- 4. Final Aggregated Health Index ---
    health_score = int((perf_score + sec_score + seo_score) / 3)

    return {
        "request_id": request_id,
        "url": url,
        "cached": cached,
        "latency_ms": latency_ms,
        "status_code": status_code,
        "health_score": health_score,
        "performance": performance_audit,
        "security": security_audit,
        "seo": seo_audit,
        "recommendations": recommendations
    }
