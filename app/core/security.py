import ipaddress
import socket
import asyncio
from urllib.parse import urlparse

class SSRFValidationError(Exception):
    """Exception raised when a URL points to a forbidden IP space (SSRF vector)."""
    pass

def is_safe_ip(ip_str: str) -> bool:
    """
    Checks if an IP address is safe for outbound public HTTP queries.
    Blocks private subnets, loopbacks, link-local, multicast, and unspecified spaces.
    """
    try:
        ip = ipaddress.ip_address(ip_str)
        # Block private (RFC 1918), loopback, link-local, reserved, multicast, and unspecified IPs
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
            or ip.is_unspecified
        ):
            return False
        return True
    except ValueError:
        return False

async def validate_ssrf(url: str) -> str:
    """
    Validates a URL against Server-Side Request Forgery (SSRF).
    Resolves the hostname and checks if any resolved IP address belongs to restricted spaces.
    Raises SSRFValidationError if unsafe or if DNS resolution fails.
    """
    parsed = urlparse(url)
    host = parsed.hostname
    if not host:
        raise SSRFValidationError("URL has no hostname")

    # Check if host is raw IP address directly
    try:
        ipaddress.ip_address(host)
        if not is_safe_ip(host):
            raise SSRFValidationError(f"Target IP {host} is in a private or restricted range")
        return host
    except ValueError:
        pass  # Host is not a raw IP address; resolve DNS

    # Resolve hostname asynchronously
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    loop = asyncio.get_event_loop()
    try:
        addrinfo = await loop.getaddrinfo(
            host,
            port,
            proto=socket.IPPROTO_TCP
        )
    except socket.gaierror as e:
        raise SSRFValidationError(f"Could not resolve host '{host}': {e}")

    for family, _, _, _, sockaddr in addrinfo:
        ip_addr = sockaddr[0]
        if not is_safe_ip(ip_addr):
            raise SSRFValidationError(f"Host '{host}' resolved to restricted IP: {ip_addr}")

    return host
