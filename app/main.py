"""FastAPI entry point and HTTP endpoints."""

import logging
import math

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app import __version__
from app.schemas import AppInfo, HealthResponse, QuoteRequest, QuoteResponse
from app.services import calculate_annual_premium

logger = logging.getLogger(__name__)
DESCRIPTION = (
    "Demonstration vehicle insurance quotation API. "
    "Uses an illustrative pricing model, not a real insurance pricing system."
)

app = FastAPI(title="SecureQuote", version=__version__, description=DESCRIPTION)


@app.exception_handler(RequestValidationError)
async def handle_validation_error(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    """Keep standard 422 errors JSON-safe even when input numbers overflow."""
    errors = jsonable_encoder(
        exc.errors(),
        custom_encoder={
            float: lambda value: value if math.isfinite(value) else str(value)
        },
    )
    return JSONResponse(status_code=422, content={"detail": errors})


@app.get("/", response_model=AppInfo, summary="Application information")
def get_app_info() -> AppInfo:
    return AppInfo(name=app.title, version=app.version, description=DESCRIPTION)


@app.get("/health", response_model=HealthResponse, summary="Application health")
def get_health() -> HealthResponse:
    return HealthResponse()


@app.post("/quote", response_model=QuoteResponse, summary="Calculate a demo quotation")
def create_quote(quote: QuoteRequest) -> QuoteResponse:
    """Return a demonstration annual premium; not a real insurance offer."""
    premium = calculate_annual_premium(quote)
    logger.info("Demonstration quotation calculated")
    return QuoteResponse(annual_premium=float(premium), coverage=quote.coverage)
