import asyncio
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, Request, HTTPException
from fastapi.responses import FileResponse
import structlog

from app.api.deps import get_redis
from app.api.middlewares.concurrency import OutboundConcurrencyGuard
from app.api.middlewares.rate_limiter import verify_rate_limit
from app.core.models import PulseRequest, PulseResponse
from app.core.security import validate_ssrf, SSRFValidationError
from app.core.cache import get_cached_response, set_cached_response
from app.core.fetcher import fetch_and_audit
from app.core.auditor import run_audit

router = APIRouter()
logger = structlog.get_logger(__name__)

@router.get("/", response_class=FileResponse)
async def read_index():
    """
    Serves the main glassmorphic SaaS dashboard SPA.
    """
    return FileResponse("app/static/index.html")


@router.get("/health")
async def health_check(redis_client = Depends(get_redis)):
    """
    Standard API health probe. Checks connectivity to the Redis backend.
    """
    redis_status = "disconnected"
    if redis_client is not None:
        try:
            await redis_client.ping()
            redis_status = "connected"
        except Exception:
            pass

    return {
        "status": "healthy",
        "timestamp": datetime.now(timezone.utc).isoformat() + "Z",
        "version": "1.0.0",
        "checks": {
            "redis": redis_status
        }
    }


@router.post("/v1/pulse", response_model=PulseResponse)
async def audit_url(
    payload: PulseRequest,
    request: Request,
    redis_client = Depends(get_redis)
):
    """
    Primary audit API endpoint. Evaluates URLs, performs SSRF validations,
    manages caches, runs parallel request capping, executes fetches, and computes scores.
    """
    request_id = getattr(request.state, "request_id", "unknown-req-id")

    # Apply per-client rate limit check
    await verify_rate_limit(request, redis_client)

    url = payload.url

    # Step 1: Pre-flight SSRF check
    try:
        await validate_ssrf(url)
    except SSRFValidationError as e:
        await logger.awarn("ssrf_validation_failed", url=url, error=str(e))
        raise HTTPException(status_code=422, detail=str(e))
    except Exception as e:
        await logger.aerror("dns_resolution_failed", url=url, error=str(e))
        raise HTTPException(status_code=422, detail=f"Failed to resolve URL destination: {e}")

    # Step 2: Query caching unless bypassed
    if not payload.bypass_cache:
        cached_result = await get_cached_response(redis_client, url)
        if cached_result:
            # Overwrite request ID and cache indicator in returned dict
            cached_result["request_id"] = request_id
            cached_result["cached"] = True
            await logger.ainfo("cache_hit", url=url)
            return PulseResponse(**cached_result)

    # Step 3: Run HTTP scrape with concurrency protection
    semaphore = request.app.state.outbound_semaphore
    async with OutboundConcurrencyGuard(semaphore):
        try:
            await logger.ainfo("fetching_target_url", url=url)
            status_code, raw_audit_data = await fetch_and_audit(
                url=url,
                request_id=request_id,
                timeout_ms=payload.timeout_ms
            )
        except asyncio.TimeoutError:
            await logger.awarn("outbound_timeout", url=url)
            raise HTTPException(status_code=504, detail="Gateway Timeout: Target URL response exceeded limits.")
        except ValueError as e:
            await logger.awarn("invalid_target_response", url=url, error=str(e))
            raise HTTPException(status_code=422, detail=str(e))
        except Exception as e:
            await logger.aerror("audit_execution_failed", url=url, error=str(e))
            raise HTTPException(status_code=502, detail=f"Bad Gateway: Error communicating with target webserver: {e}")

    # Step 4: Run Audit Engine computations
    audit_result = run_audit(raw_audit_data)

    # Step 5: Write final audit details to Redis cache
    if status_code == 200:
        await set_cached_response(redis_client, url, audit_result)

    return PulseResponse(**audit_result)
