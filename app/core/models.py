from typing import Optional, List
from pydantic import BaseModel, Field, field_validator
from urllib.parse import urlparse

class PulseRequest(BaseModel):
    url: str = Field(..., description="The target URL to inspect and audit")
    timeout_ms: Optional[int] = Field(None, description="Optional timeout override in milliseconds")
    bypass_cache: bool = Field(False, description="Flag to force a cache bypass")

    @field_validator("url")
    @classmethod
    def validate_url(cls, v: str) -> str:
        parsed = urlparse(v)
        if parsed.scheme not in ("http", "https"):
            raise ValueError("URL scheme must be http or https")
        if not parsed.netloc:
            raise ValueError("URL must have a valid domain/host")
        return v

    model_config = {
        "json_schema_extra": {
            "example": {
                "url": "https://example.com",
                "timeout_ms": 4000,
                "bypass_cache": False
            }
        }
    }

# --- Nested Audit Schemas ---

class PerformanceAudit(BaseModel):
    score: int = Field(..., description="Calculated performance score (0-100)")
    response_time_ms: int = Field(..., description="Target server latency in milliseconds")
    page_size_bytes: int = Field(..., description="Extracted HTML content weight in bytes")
    redirect_count: int = Field(..., description="Number of HTTP redirect hops executed")
    is_compressed: bool = Field(..., description="Flag showing if the payload was served compressed")
    compression_type: Optional[str] = Field(None, description="Type of compression used (gzip, br, deflate, etc.)")

class SSLInfo(BaseModel):
    valid: bool = Field(..., description="Flag showing if the TLS connection was validated successfully")
    issuer: Optional[str] = Field(None, description="Common name or org name of the CA issuer")
    days_remaining: Optional[int] = Field(None, description="Days remaining until certificate expiration")

class SecurityHeaders(BaseModel):
    strict_transport_security: bool = Field(..., description="Presence indicator of Strict-Transport-Security (HSTS)")
    content_security_policy: bool = Field(..., description="Presence indicator of Content-Security-Policy (CSP)")
    x_frame_options: bool = Field(..., description="Presence indicator of X-Frame-Options (frame restriction)")
    x_content_type_options: bool = Field(..., description="Presence indicator of X-Content-Type-Options (MIME sniffing restriction)")
    referrer_policy: bool = Field(..., description="Presence indicator of Referrer-Policy")
    permissions_policy: bool = Field(..., description="Presence indicator of Permissions-Policy")

class SecurityAudit(BaseModel):
    score: int = Field(..., description="Calculated security score (0-100)")
    ssl: SSLInfo = Field(..., description="TLS certificate verification details")
    headers: SecurityHeaders = Field(..., description="Security headers inspection checklist")

class OGTags(BaseModel):
    title: Optional[str] = Field(None, description="og:title tag contents")
    description: Optional[str] = Field(None, description="og:description tag contents")
    image: Optional[str] = Field(None, description="og:image tag target path")

class TwitterCard(BaseModel):
    title: Optional[str] = Field(None, description="twitter:title tag contents")
    description: Optional[str] = Field(None, description="twitter:description tag contents")
    image: Optional[str] = Field(None, description="twitter:image tag target path")

class SEOAudit(BaseModel):
    score: int = Field(..., description="Calculated SEO score (0-100)")
    title: Optional[str] = Field(None, description="Document title tag contents")
    description: Optional[str] = Field(None, description="Document meta description tag contents")
    canonical_url: Optional[str] = Field(None, description="Document canonical link href target")
    h1_count: int = Field(..., description="Total count of H1 headers on the page")
    images_missing_alt: int = Field(..., description="Total count of image tags lacking alt attributes")
    meta_robots: Optional[str] = Field(None, description="Document meta robots policy configuration")
    og_tags: OGTags = Field(..., description="Extracted OpenGraph protocol definitions")
    twitter_card: TwitterCard = Field(..., description="Extracted Twitter cards metadata configurations")

# --- Consolidated Audit Response ---

class PulseResponse(BaseModel):
    request_id: str = Field(..., description="Unique UUID assigned to this audit cycle")
    url: str = Field(..., description="Canonical target URL evaluated")
    cached: bool = Field(..., description="Flag indicating if the response was served from cache")
    latency_ms: int = Field(..., description="API round-trip response time in milliseconds")
    status_code: int = Field(..., description="HTTP status code returned by target server")
    health_score: int = Field(..., description="Aggregated total page health index (0-100)")
    performance: PerformanceAudit = Field(..., description="Detailed page load speed audit metrics")
    security: SecurityAudit = Field(..., description="Detailed TLS and transport protection audits")
    seo: SEOAudit = Field(..., description="Detailed metadata and search layout crawls")
    recommendations: List[str] = Field(..., description="Actionable recommendations listing ways to optimize the page health")

    model_config = {
        "json_schema_extra": {
            "example": {
                "request_id": "c0556272-8f92-498c-85a4-569d300ad8c4",
                "url": "https://example.com",
                "cached": False,
                "latency_ms": 234,
                "status_code": 200,
                "health_score": 88,
                "performance": {
                    "score": 90,
                    "response_time_ms": 234,
                    "page_size_bytes": 10240,
                    "redirect_count": 0,
                    "is_compressed": True,
                    "compression_type": "gzip"
                },
                "security": {
                    "score": 85,
                    "ssl": {
                        "valid": True,
                        "issuer": "Let's Encrypt",
                        "days_remaining": 54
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
        }
    }
