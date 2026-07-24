import time
import socket
import asyncio
from datetime import datetime, timezone
from typing import Dict, Any, Tuple, Optional
from urllib.parse import urlparse
from bs4 import BeautifulSoup
import httpx
import httpcore

from app.config import settings
from app.core.security import is_safe_ip, SSRFValidationError
from app.core.models import SSLInfo

class SSRFSafeBackend(httpcore.AsyncNetworkBackend):
    """
    Custom HTTPCore Network Backend that intercepts TCP connections and validates
    SSRF vulnerabilities before establishing sockets.
    """
    def __init__(self):
        self._backend = httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        *args,
        **kwargs
    ) -> httpcore.AsyncNetworkStream:
        try:
            import ipaddress
            ipaddress.ip_address(host)
            if not is_safe_ip(host):
                raise SSRFValidationError(f"Target IP {host} is restricted")
        except ValueError:
            loop = asyncio.get_event_loop()
            try:
                addrinfo = await loop.getaddrinfo(
                    host,
                    port,
                    proto=socket.IPPROTO_TCP
                )
            except socket.gaierror as e:
                raise SSRFValidationError(f"Could not resolve hostname '{host}': {e}")

            for family, _, _, _, sockaddr in addrinfo:
                ip_addr = sockaddr[0]
                if not is_safe_ip(ip_addr):
                    raise SSRFValidationError(f"Host '{host}' resolved to restricted IP: {ip_addr}")

        return await self._backend.connect_tcp(host, port, *args, **kwargs)

    async def connect_unix(self, *args, **kwargs) -> httpcore.AsyncNetworkStream:
        raise SSRFValidationError("Unix domain socket connections are forbidden")


def parse_html_metadata(html_content: bytes) -> Dict[str, Any]:
    """
    Parses HTML content to extract core SEO and tag metrics.
    Runs on a CPU-bound thread pool.
    """
    try:
        soup = BeautifulSoup(html_content, "html.parser")
        
        # Title
        title = soup.title.string.strip() if soup.title and soup.title.string else None
        
        # Meta Description
        description = None
        desc_tag = (
            soup.find("meta", attrs={"name": "description"}) or
            soup.find("meta", attrs={"property": "og:description"})
        )
        if desc_tag:
            description = desc_tag.get("content", "")
            if isinstance(description, list):
                description = " ".join(description)
            description = description.strip() if description else None

        # Canonical Link
        canonical_url = None
        canonical_tag = soup.find("link", attrs={"rel": "canonical"})
        if canonical_tag:
            canonical_url = canonical_tag.get("href")
            if isinstance(canonical_url, list):
                canonical_url = canonical_url[0]
            canonical_url = canonical_url.strip() if canonical_url else None

        # Meta Robots
        meta_robots = None
        robots_tag = soup.find("meta", attrs={"name": "robots"})
        if robots_tag:
            meta_robots = robots_tag.get("content")
            if isinstance(meta_robots, list):
                meta_robots = " ".join(meta_robots)
            meta_robots = meta_robots.strip() if meta_robots else None

        # H1 count
        h1_count = len(soup.find_all("h1"))

        # Image tags lacking alt attributes
        img_tags = soup.find_all("img")
        images_missing_alt = 0
        for img in img_tags:
            alt = img.get("alt")
            if alt is None or (isinstance(alt, str) and not alt.strip()):
                images_missing_alt += 1

        # OpenGraph tags
        og_title = soup.find("meta", attrs={"property": "og:title"})
        og_desc = soup.find("meta", attrs={"property": "og:description"})
        og_img = soup.find("meta", attrs={"property": "og:image"})
        og_tags = {
            "title": og_title.get("content", "").strip() if og_title and og_title.get("content") else None,
            "description": og_desc.get("content", "").strip() if og_desc and og_desc.get("content") else None,
            "image": og_img.get("content", "").strip() if og_img and og_img.get("content") else None
        }

        # Twitter Card tags
        tw_title = (
            soup.find("meta", attrs={"name": "twitter:title"}) or
            soup.find("meta", attrs={"property": "twitter:title"})
        )
        tw_desc = (
            soup.find("meta", attrs={"name": "twitter:description"}) or
            soup.find("meta", attrs={"property": "twitter:description"})
        )
        tw_img = (
            soup.find("meta", attrs={"name": "twitter:image"}) or
            soup.find("meta", attrs={"property": "twitter:image"})
        )
        twitter_card = {
            "title": tw_title.get("content", "").strip() if tw_title and tw_title.get("content") else None,
            "description": tw_desc.get("content", "").strip() if tw_desc and tw_desc.get("content") else None,
            "image": tw_img.get("content", "").strip() if tw_img and tw_img.get("content") else None
        }

        return {
            "title": title or "",
            "description": description or "",
            "canonical_url": canonical_url or "",
            "h1_count": h1_count,
            "images_missing_alt": images_missing_alt,
            "meta_robots": meta_robots or "",
            "og_tags": og_tags,
            "twitter_card": twitter_card
        }
    except Exception:
        return {
            "title": "",
            "description": "",
            "canonical_url": "",
            "h1_count": 0,
            "images_missing_alt": 0,
            "meta_robots": "",
            "og_tags": {"title": None, "description": None, "image": None},
            "twitter_card": {"title": None, "description": None, "image": None}
        }


def extract_ssl_info(response: httpx.Response) -> SSLInfo:
    """
    Extracts TLS peer certificate details. Returns invalid state gracefully for HTTP targets.
    """
    ssl_obj = response.extensions.get("ssl_object")
    if not ssl_obj:
        stream = response.extensions.get("network_stream")
        if stream:
            ssl_obj = stream.get_extra_info("ssl_object")

    if not ssl_obj:
        return SSLInfo(valid=False, issuer="None (Insecure Connection)", days_remaining=0)

    try:
        peercert = ssl_obj.getpeercert()
        if not peercert:
            return SSLInfo(valid=False, issuer="Self-Signed/Invalid", days_remaining=0)

        # Parse issuer
        issuer_tuple = peercert.get("issuer", ())
        issuer_name = "Unknown"
        for rdn in issuer_tuple:
            for key, val in rdn:
                if key == "commonName" or key == "organizationName":
                    issuer_name = val
                    break

        # Parse expiration date
        not_after_str = peercert.get("notAfter")
        days_remaining = 0
        if not_after_str:
            expiry = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
            expiry = expiry.replace(tzinfo=timezone.utc)
            delta = expiry - datetime.now(timezone.utc)
            days_remaining = max(0, delta.days)

        return SSLInfo(
            valid=True,
            issuer=issuer_name,
            days_remaining=days_remaining
        )
    except Exception:
        return SSLInfo(valid=False, issuer="Error Parsing Cert", days_remaining=0)


async def fetch_and_audit(
    url: str,
    request_id: str,
    timeout_ms: Optional[int] = None
) -> Tuple[int, Dict[str, Any]]:
    """
    Queries the target URL, extracts header and SSL details, stream limits the size,
    and returns parsed raw audit attributes.
    """
    timeout_sec = (timeout_ms / 1000.0) if timeout_ms else settings.OUTBOUND_TIMEOUT_SEC

    # Construct safe egress transport
    transport = httpx.AsyncHTTPTransport(verify=True)
    transport._pool._network_backend = SSRFSafeBackend()

    headers = {
        "User-Agent": "PagePulseBot/1.0 (+https://github.com/saigirish050704/page-pulse)",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Encoding": "gzip, deflate, br"
    }

    start_time = time.perf_counter()

    async with httpx.AsyncClient(transport=transport, follow_redirects=True, max_redirects=3) as client:
        try:
            async with client.stream("GET", url, headers=headers, timeout=timeout_sec) as response:
                content_type = response.headers.get("content-type", "")
                
                # Content type enforcement
                if "text/html" not in content_type and "application/xhtml+xml" not in content_type:
                    raise ValueError(f"Unsupported Content-Type served: {content_type}")

                body_chunks = []
                bytes_read = 0
                
                async for chunk in response.aiter_bytes():
                    bytes_read += len(chunk)
                    if bytes_read > settings.MAX_RESPONSE_SIZE_BYTES:
                        raise ValueError(f"Response body exceeded limit of {settings.MAX_RESPONSE_SIZE_BYTES} bytes")
                    body_chunks.append(chunk)

                body = b"".join(body_chunks)
                latency_ms = int((time.perf_counter() - start_time) * 1000)

                # Count redirects
                redirect_count = len(response.history)

                # Compression detection
                content_encoding = response.headers.get("content-encoding", "")
                is_compressed = bool(content_encoding)
                compression_type = content_encoding if is_compressed else "none"

                # Security headers checks (case-insensitive)
                headers_lower = {k.lower(): v for k, v in response.headers.items()}
                security_headers = {
                    "strict_transport_security": "strict-transport-security" in headers_lower,
                    "content_security_policy": "content-security-policy" in headers_lower,
                    "x_frame_options": "x-frame-options" in headers_lower,
                    "x_content_type_options": "x-content-type-options" in headers_lower,
                    "referrer_policy": "referrer-policy" in headers_lower,
                    "permissions_policy": "permissions-policy" in headers_lower
                }

                # HTML elements parsing
                parsed_meta = await asyncio.to_thread(parse_html_metadata, body)
                ssl_info = extract_ssl_info(response)

                return response.status_code, {
                    "request_id": request_id,
                    "url": url,
                    "cached": False,
                    "latency_ms": latency_ms,
                    "status_code": response.status_code,
                    "raw_performance": {
                        "response_time_ms": latency_ms,
                        "page_size_bytes": bytes_read,
                        "redirect_count": redirect_count,
                        "is_compressed": is_compressed,
                        "compression_type": compression_type
                    },
                    "raw_security": {
                        "is_https": url.lower().startswith("https://"),
                        "ssl": ssl_info.model_dump(),
                        "headers": security_headers
                    },
                    "raw_seo": parsed_meta
                }

        except httpx.HTTPError as e:
            if isinstance(e, httpx.TimeoutException):
                raise asyncio.TimeoutError("Target URL request timed out")
            raise RuntimeError(f"Audit request failed: {e}")
