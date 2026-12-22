"""Lightweight RFC 7807 error handling for SentinelAI FastAPI routes."""

from __future__ import annotations

from http import HTTPStatus
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from sentinel_ai.api.schemas import ProblemDetails
from sentinel_ai.config.logging import get_logger
from sentinel_ai.domain.exceptions import SentinelError

logger = get_logger(__name__)

PROBLEM_JSON_MEDIA_TYPE = "application/problem+json"


def _request_id(request: Request) -> str | None:
    value = getattr(request.state, "request_id", None)
    return str(value) if value is not None else None


def _http_title(status_code: int) -> str:
    try:
        return HTTPStatus(status_code).phrase
    except ValueError:
        return "Error"


def _problem_response(
    *,
    status_code: int,
    detail: str,
    error_code: str,
    request: Request,
    errors: list[dict[str, Any]] | None = None,
) -> JSONResponse:
    problem = ProblemDetails(
        title=_http_title(status_code),
        status=status_code,
        detail=detail,
        error_code=error_code,
        request_id=_request_id(request),
        errors=errors,
    )
    return JSONResponse(
        status_code=status_code,
        content=problem.model_dump(exclude_none=True),
        media_type=PROBLEM_JSON_MEDIA_TYPE,
    )


def register_exception_handlers(app: FastAPI) -> None:
    """Attach domain, validation, and fallback RFC 7807 exception handlers."""

    @app.exception_handler(SentinelError)
    async def handle_sentinel_error(request: Request, exc: SentinelError) -> JSONResponse:
        logger.warning(
            "api_domain_error",
            error_code=exc.error_code,
            status_code=exc.http_status,
            request_id=_request_id(request),
            path=str(request.url.path),
        )
        return _problem_response(
            status_code=exc.http_status,
            detail=exc.message,
            error_code=exc.error_code,
            request=request,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        sanitized_errors: list[dict[str, Any]] = [
            {
                "loc": list(err.get("loc", ())),
                "msg": str(err.get("msg", "Invalid value")),
                "type": str(err.get("type", "value_error")),
            }
            for err in exc.errors()
        ]
        return _problem_response(
            status_code=422,
            detail="Request validation failed",
            error_code="ERR_VALIDATION",
            request=request,
            errors=sanitized_errors,
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        logger.exception(
            "api_unhandled_error",
            request_id=_request_id(request),
            path=str(request.url.path),
            error_type=type(exc).__name__,
        )
        return _problem_response(
            status_code=500,
            detail="An unexpected internal error occurred",
            error_code="ERR_SENTINEL_INTERNAL",
            request=request,
        )
