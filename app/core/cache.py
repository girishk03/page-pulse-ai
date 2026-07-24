import json
import hashlib
from typing import Optional, Dict, Any
import redis.asyncio as aioredis

from app.config import settings

def get_cache_key(url: str) -> str:
    """
    Computes a deterministic Redis key based on a SHA-256 hash of the normalized URL.
    """
    normalized_url = url.strip().lower()
    hashed = hashlib.sha256(normalized_url.encode("utf-8")).hexdigest()
    return f"page_pulse:cache:{hashed}"


async def get_cached_response(
    redis_client: Optional[aioredis.Redis],
    url: str
) -> Optional[Dict[str, Any]]:
    """
    Fetches the cached URL audit from Redis.
    Bypasses cache gracefully if Redis is offline or encounters connection failures.
    """
    if redis_client is None:
        return None

    try:
        key = get_cache_key(url)
        cached_data = await redis_client.get(key)
        if cached_data:
            return json.loads(cached_data)
    except Exception:
        # Log failure internally (structlog will capture it if configured), fallback to cache miss
        pass
    return None


async def set_cached_response(
    redis_client: Optional[aioredis.Redis],
    url: str,
    response_data: Dict[str, Any],
    ttl_seconds: Optional[int] = None
) -> None:
    """
    Saves a URL audit result to Redis cache with a specified TTL.
    Fails gracefully if Redis is offline.
    """
    if redis_client is None:
        return

    try:
        key = get_cache_key(url)
        ttl = ttl_seconds or settings.DEFAULT_CACHE_TTL_SEC
        await redis_client.setex(key, ttl, json.dumps(response_data))
    except Exception:
        # Fallback gracefully
        pass
