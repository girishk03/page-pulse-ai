from fastapi import Request
from typing import Optional
import redis.asyncio as aioredis

async def get_redis(request: Request) -> Optional[aioredis.Redis]:
    """
    Dependency injection helper to retrieve the shared Redis connection from the application state.
    Returns None if Redis is not configured or fails to connect.
    """
    return getattr(request.app.state, "redis", None)
