import asyncio
from fastapi import HTTPException

class OutboundConcurrencyGuard:
    """
    Context manager to limit concurrent outbound requests.
    If the limit is hit and a slot is not acquired within a timeout,
    raises HTTP 503 (Service Unavailable).
    """
    def __init__(self, semaphore: asyncio.Semaphore, wait_timeout_sec: float = 2.0):
        self._semaphore = semaphore
        self._wait_timeout_sec = wait_timeout_sec

    async def __aenter__(self):
        try:
            # Wait up to wait_timeout_sec to acquire a slot in the semaphore
            await asyncio.wait_for(self._semaphore.acquire(), timeout=self._wait_timeout_sec)
        except asyncio.TimeoutError:
            raise HTTPException(
                status_code=503,
                detail="Page Pulse is currently handling maximum concurrent audits. Please try again shortly."
            )
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        self._semaphore.release()
