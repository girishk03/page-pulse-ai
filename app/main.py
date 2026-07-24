import asyncio
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
import redis.asyncio as aioredis
import structlog

from app.config import settings
from app.api.endpoints import router
from app.api.middlewares.logging import LoggingMiddleware

# Configure structlog
structlog.configure(
    processors=[
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.JSONRenderer()
    ],
    context_class=dict,
    logger_factory=structlog.PrintLoggerFactory(),
    cache_logger_on_first_use=True
)

logger = structlog.get_logger(__name__)

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialize resource pools on startup
    await logger.ainfo("starting_page_pulse_service", config=settings.model_dump())
    
    # Establish async Redis client connection pool
    try:
        redis_client = aioredis.from_url(
            settings.REDIS_URL,
            decode_responses=True,
            socket_timeout=2.0,
            socket_connect_timeout=2.0
        )
        # Test connection ping
        await redis_client.ping()
        app.state.redis = redis_client
        await logger.ainfo("redis_connected")
    except Exception as e:
        app.state.redis = None
        await logger.aerror("redis_connection_failed", error=str(e), msg="Running without Redis distributed caching/rate-limiting fallback.")

    # Initialize Outbound Concurrency Semaphore within the active running event loop
    app.state.outbound_semaphore = asyncio.Semaphore(settings.MAX_CONCURRENCY)
    
    yield

    # Release resources on shutdown
    if getattr(app.state, "redis", None) is not None:
        await app.state.redis.close()
        await logger.ainfo("redis_connection_closed")
    await logger.ainfo("stopping_page_pulse_service")


app = FastAPI(
    title="Page Pulse API",
    description="Asynchronous, production-grade URL validation, performance auditing, and metadata inspection service.",
    version="1.0.0",
    lifespan=lifespan
)

# Wire structured logging middlewares
app.add_middleware(LoggingMiddleware)

# Bind router
app.include_router(router)

# --- Structured Error Response Handlers ---

@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    """
    Overrides default validation error responses to return a clean, structured JSON format.
    """
    request_id = getattr(request.state, "request_id", "unknown-req-id")
    errors = []
    for error in exc.errors():
        # Clean up field location names
        field = " -> ".join(str(loc) for loc in error["loc"] if loc != "body")
        errors.append({
            "field": field or "payload",
            "message": error["msg"]
        })

    await logger.awarn("request_validation_failed", errors=errors)
    return JSONResponse(
        status_code=422,
        content={
            "request_id": request_id,
            "error": "ValidationFailed",
            "message": "Input validation failed. Please check payload formats.",
            "details": errors
        }
    )

@app.exception_handler(Exception)
async def generic_exception_handler(request: Request, exc: Exception):
    """
    Global handler capturing uncaught runtime failures, avoiding leaking stack traces
    to API users while returning structured outputs.
    """
    request_id = getattr(request.state, "request_id", "unknown-req-id")
    await logger.aerror("internal_server_error", error=str(exc))
    return JSONResponse(
        status_code=500,
        content={
            "request_id": request_id,
            "error": "InternalServerError",
            "message": "An unexpected server-side error occurred. Please contact service administrators."
        }
    )
