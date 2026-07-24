import time
import uuid
from typing import Optional
from fastapi import Request, HTTPException
import redis.asyncio as aioredis

from app.config import settings

async def verify_rate_limit(
    request: Request,
    redis_client: Optional[aioredis.Redis] = None
) -> None:
    """
    Checks the client's current request count within a sliding window.
    Rate limit keys are identified by:
      1. X-Client-ID header
      2. Client host IP (fallback)
    Bypasses rate limiting if Redis is down (fails safe).
    """
    if redis_client is None:
        # Fail-safe if Redis is offline
        return

    # Extract client identification
    client_id = request.headers.get("X-Client-ID")
    if not client_id:
        client_id = request.client.host if request.client else "unknown-ip"

    key = f"page_pulse:rate_limit:{client_id}"
    now = time.time()
    
    # We use a 1.0 second window, capped by the BURST setting
    window_sec = 1.0
    limit = settings.RATE_LIMIT_BURST

    try:
        # Use an atomic Redis pipeline to prune old timestamps, add the new check, and count
        pipe = redis_client.pipeline()
        
        # Clear members older than the window
        pipe.zremrangebyscore(key, 0, now - window_sec)
        
        # Inject current query (member string must be unique to allow multiple items with same score)
        unique_member = f"{now}-{uuid.uuid4()}"
        pipe.zadd(key, {unique_member: now})
        
        # Count remaining queries in current window
        pipe.zcard(key)
        
        # Ensure the key auto-expires to clean up inactive clients
        pipe.expire(key, int(window_sec * 2) + 2)
        
        # Execute pipeline
        results = await pipe.execute()
        current_request_count = results[2]

        if current_request_count > limit:
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded. Too many requests."
            )
            
    except HTTPException:
        raise
    except Exception:
        # Fail safe if Redis connectivity fails
        pass
