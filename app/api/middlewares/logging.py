import uuid
import time
from contextvars import ContextVar
from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
import structlog

# Context variable to hold the Request ID for the current thread/task context
request_id_var: ContextVar[str] = ContextVar("request_id", default="")

logger = structlog.get_logger(__name__)

class LoggingMiddleware(BaseHTTPMiddleware):
    """
    Middleware that generates and injects unique request IDs,
    binds them to structlog thread-local context variables,
    and logs request start/completion metrics.
    """
    async def dispatch(self, request: Request, call_next) -> Response:
        # Extract request ID from incoming headers or generate a new UUID
        request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        request_id_var.set(request_id)

        # Clear and bind contextvars for structlog
        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(request_id=request_id)

        # Attach request_id to request state so handlers can query it
        request.state.request_id = request_id

        start_time = time.perf_counter()
        client_ip = request.client.host if request.client else "unknown"

        # Log initial request arrival
        await logger.ainfo(
            "http_request_start",
            method=request.method,
            path=request.url.path,
            client_ip=client_ip
        )

        try:
            response = await call_next(request)
            duration_ms = int((time.perf_counter() - start_time) * 1000)

            # Append the Request ID to the response header
            response.headers["X-Request-ID"] = request_id

            await logger.ainfo(
                "http_request_completed",
                method=request.method,
                path=request.url.path,
                status_code=response.status_code,
                duration_ms=duration_ms
            )
            return response

        except Exception as e:
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            await logger.aerror(
                "http_request_failed",
                method=request.method,
                path=request.url.path,
                error=str(e),
                duration_ms=duration_ms
            )
            raise e
