import asyncio
import pytest
from fastapi import FastAPI
from httpx import AsyncClient, MockTransport, Response
import redis.asyncio as aioredis

from app.main import app as fastapi_app
from app.api.deps import get_redis

class MockPipeline:
    def __init__(self, client):
        self.client = client
        self.commands = []

    def zremrangebyscore(self, key: str, min_val: float, max_val: float):
        self.commands.append(("zrem", key, max_val))
        return self

    def zadd(self, key: str, mapping: dict):
        self.commands.append(("zadd", key, mapping))
        return self

    def zcard(self, key: str):
        self.commands.append(("zcard", key))
        return self

    def expire(self, key: str, seconds: int):
        self.commands.append(("expire", key, seconds))
        return self

    async def execute(self):
        results = []
        for cmd in self.commands:
            op = cmd[0]
            if op == "zrem":
                key, limit = cmd[1], cmd[2]
                zset = self.client.zsets.setdefault(key, [])
                # Filter out expired members
                self.client.zsets[key] = [(m, s) for m, s in zset if s > limit]
                results.append(0)
            elif op == "zadd":
                key, mapping = cmd[1], cmd[2]
                zset = self.client.zsets.setdefault(key, [])
                for m, s in mapping.items():
                    zset.append((m, s))
                results.append(1)
            elif op == "zcard":
                key = cmd[1]
                results.append(len(self.client.zsets.get(key, [])))
            elif op == "expire":
                results.append(True)
        return results


class MockRedis:
    """Mock Redis client simulating Pings, caching, and atomic pipelines."""
    def __init__(self):
        self.cache = {}
        self.zsets = {}

    async def ping(self):
        return True

    async def get(self, key: str):
        return self.cache.get(key)

    async def setex(self, key: str, ttl: int, value: str):
        self.cache[key] = value
        return True

    def pipeline(self):
        return MockPipeline(self)

    async def close(self):
        pass


@pytest.fixture
def mock_redis():
    return MockRedis()


@pytest.fixture
async def client(mock_redis):
    """
    Overrides dependencies to use MockRedis and yields an async test client.
    """
    async def override_get_redis():
        return mock_redis

    fastapi_app.dependency_overrides[get_redis] = override_get_redis
    
    # Store MockRedis in app state
    fastapi_app.state.redis = mock_redis
    fastapi_app.state.outbound_semaphore = asyncio.Semaphore(10)

    import httpx
    async with AsyncClient(transport=httpx.ASGITransport(app=fastapi_app), base_url="http://test") as ac:
        yield ac

    fastapi_app.dependency_overrides.clear()
