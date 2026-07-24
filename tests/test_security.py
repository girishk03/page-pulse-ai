import pytest
from app.core.security import is_safe_ip, validate_ssrf, SSRFValidationError

def test_is_safe_ip():
    # Assert private subnets are unsafe
    assert not is_safe_ip("127.0.0.1")
    assert not is_safe_ip("10.0.0.5")
    assert not is_safe_ip("192.168.1.100")
    assert not is_safe_ip("172.16.0.1")
    assert not is_safe_ip("169.254.169.254")
    assert not is_safe_ip("::1")

    # Assert public IPs are safe
    assert is_safe_ip("8.8.8.8")
    assert is_safe_ip("1.1.1.1")
    assert is_safe_ip("142.250.190.46")  # Google IP


@pytest.mark.asyncio
async def test_validate_ssrf_malicious_ips():
    # Loopback IP
    with pytest.raises(SSRFValidationError):
        await validate_ssrf("http://127.0.0.1/admin")

    # AWS metadata IP
    with pytest.raises(SSRFValidationError):
        await validate_ssrf("http://169.254.169.254/latest/meta-data")


@pytest.mark.asyncio
async def test_validate_ssrf_resolves_unsafe():
    # Localhost domain
    with pytest.raises(SSRFValidationError):
        await validate_ssrf("http://localhost:8080/metrics")


@pytest.mark.asyncio
async def test_validate_ssrf_invalid_host():
    # Non-existent domain
    with pytest.raises(SSRFValidationError):
        await validate_ssrf("http://non-existent-domain-xyz-abc.com")


@pytest.mark.asyncio
async def test_validate_ssrf_valid_public_domain():
    # Safe public domain resolution should return the hostname
    host = await validate_ssrf("https://google.com")
    assert host == "google.com"
