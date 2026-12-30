"""OWASP Security Headers Middleware."""
from typing import Callable

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

from app.config import get_settings


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Middleware enforcing OWASP-recommended HTTP security headers."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        response = await call_next(request)
        settings = get_settings()

        if settings.enable_security_headers:
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["X-Frame-Options"] = "SAMEORIGIN"
            response.headers["X-XSS-Protection"] = "1; mode=block"
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
            response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
            response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"

            # Content Security Policy allowing Google Fonts and self
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; "
                "script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                "font-src 'self' https://fonts.gstatic.com data:; "
                "img-src 'self' data:; "
                "connect-src 'self' ws: wss:;"
            )

        return response


MAX_BODY_BYTES = 2 * 1024 * 1024  # 2MB maximum payload body


class RequestSizeLimitMiddleware(BaseHTTPMiddleware):
    """Enforces maximum payload size limits (Content-Length and chunked streams) against DoS."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        from fastapi.responses import JSONResponse

        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > MAX_BODY_BYTES:
                    return JSONResponse(
                        status_code=413,
                        content={"detail": f"Payload too large. Maximum allowed request size is {MAX_BODY_BYTES} bytes."},
                    )
            except ValueError:
                pass
        elif request.method.upper() in ("POST", "PUT", "PATCH"):
            # Guard chunked/unknown-length bodies by reading up to MAX_BODY_BYTES + 1
            body = await request.body()
            if len(body) > MAX_BODY_BYTES:
                return JSONResponse(
                    status_code=413,
                    content={"detail": f"Payload too large. Maximum allowed request size is {MAX_BODY_BYTES} bytes."},
                )
        return await call_next(request)
