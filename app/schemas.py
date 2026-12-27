"""Request and response contracts for the API."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Coverage = Literal["basic", "standard", "premium"]


class AppInfo(BaseModel):
    name: str
    version: str
    description: str


class HealthResponse(BaseModel):
    status: Literal["healthy"] = "healthy"


class QuoteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    age: int = Field(strict=True, ge=18, le=100, description="Driver age in years.")
    vehicle_value: float = Field(
        strict=True,
        gt=0,
        le=1_000_000,
        allow_inf_nan=False,
        description="Vehicle value in EUR; greater than zero and at most 1,000,000.",
    )
    coverage: Coverage


class QuoteResponse(BaseModel):
    annual_premium: float = Field(
        ge=0,
        allow_inf_nan=False,
        description="Demonstration annual premium in EUR, rounded to cents.",
    )
    currency: Literal["EUR"] = "EUR"
    coverage: Coverage
