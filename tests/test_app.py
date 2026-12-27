"""Exercise HTTP contracts, validation, and independent pricing examples."""

import json
import logging
from collections.abc import AsyncIterator
from decimal import Decimal

import pytest
from httpx import ASGITransport, AsyncClient

from app.main import app
from app.schemas import Coverage, QuoteRequest
from app.services import calculate_annual_premium


pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as test_client:
        yield test_client


@pytest.fixture
def valid_quote() -> dict[str, object]:
    return {"age": 30, "vehicle_value": 20_000, "coverage": "standard"}


async def test_root(client: AsyncClient) -> None:
    response = await client.get("/")

    assert response.status_code == 200
    assert response.json() == {
        "name": "SecureQuote",
        "version": "0.1.0",
        "description": (
            "Demonstration vehicle insurance quotation API. "
            "Uses an illustrative pricing model, not a real insurance pricing system."
        ),
    }


async def test_health(client: AsyncClient) -> None:
    response = await client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "healthy"}


async def test_valid_quote(client: AsyncClient, valid_quote: dict[str, object]) -> None:
    response = await client.post("/quote", json=valid_quote)

    assert response.status_code == 200
    assert response.json() == {
        "annual_premium": 750.0,
        "currency": "EUR",
        "coverage": "standard",
    }


@pytest.mark.parametrize("age", [17, 101, 30.5, "30", True, None])
async def test_invalid_age(
    client: AsyncClient, valid_quote: dict[str, object], age: object
) -> None:
    valid_quote["age"] = age
    response = await client.post("/quote", json=valid_quote)

    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["body", "age"]


@pytest.mark.parametrize("vehicle_value", [0, -1, 1_000_000.01, "20000", True, None])
async def test_invalid_vehicle_value(
    client: AsyncClient, valid_quote: dict[str, object], vehicle_value: object
) -> None:
    valid_quote["vehicle_value"] = vehicle_value
    response = await client.post("/quote", json=valid_quote)

    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["body", "vehicle_value"]


@pytest.mark.parametrize("field", ["age", "vehicle_value", "coverage", "unexpected"])
async def test_non_finite_input(client: AsyncClient, field: str) -> None:
    # 1e309 is valid JSON number syntax but exceeds the finite float range.
    payload = {"age": 30, "vehicle_value": 20_000, "coverage": "basic", field: "overflow"}
    body = json.dumps(payload).replace('"overflow"', "1e309")
    response = await client.post(
        "/quote",
        content=body,
        headers={"Content-Type": "application/json"},
    )

    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["body", field]


@pytest.mark.parametrize("coverage", ["invalid", "BASIC", "", 1, None])
async def test_invalid_coverage(
    client: AsyncClient, valid_quote: dict[str, object], coverage: object
) -> None:
    valid_quote["coverage"] = coverage
    response = await client.post("/quote", json=valid_quote)

    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["body", "coverage"]


@pytest.mark.parametrize("field", ["age", "vehicle_value", "coverage"])
async def test_missing_required_field(
    client: AsyncClient, valid_quote: dict[str, object], field: str
) -> None:
    del valid_quote[field]
    response = await client.post("/quote", json=valid_quote)

    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["body", field]
    assert response.json()["detail"][0]["type"] == "missing"


async def test_missing_body(client: AsyncClient) -> None:
    response = await client.post("/quote")
    assert response.status_code == 422


async def test_unknown_field(client: AsyncClient, valid_quote: dict[str, object]) -> None:
    valid_quote["unexpected"] = "value"
    response = await client.post("/quote", json=valid_quote)

    assert response.status_code == 422
    assert response.json()["detail"][0]["type"] == "extra_forbidden"


@pytest.mark.parametrize(
    ("age", "coverage", "expected"),
    [
        (18, "basic", "900.00"),
        (24, "standard", "1125.00"),
        (25, "basic", "600.00"),
        (30, "standard", "750.00"),
        (65, "premium", "900.00"),
        (66, "basic", "720.00"),
        (100, "premium", "1080.00"),
    ],
)
def test_deterministic_calculation(age: int, coverage: Coverage, expected: str) -> None:
    quote = QuoteRequest(age=age, vehicle_value=20_000, coverage=coverage)

    assert calculate_annual_premium(quote) == Decimal(expected)
    assert calculate_annual_premium(quote) == Decimal(expected)


def test_rounding_half_up() -> None:
    quote = QuoteRequest(age=30, vehicle_value=100.50, coverage="basic")

    assert calculate_annual_premium(quote) == Decimal("3.02")


@pytest.mark.parametrize(("age", "vehicle_value"), [(18, 0.01), (100, 1_000_000)])
async def test_valid_boundaries(client: AsyncClient, age: int, vehicle_value: float) -> None:
    response = await client.post(
        "/quote", json={"age": age, "vehicle_value": vehicle_value, "coverage": "basic"}
    )

    assert response.status_code == 200


async def test_repeated_quotes_match(client: AsyncClient, valid_quote: dict[str, object]) -> None:
    first = await client.post("/quote", json=valid_quote)
    second = await client.post("/quote", json=valid_quote)

    assert first.status_code == second.status_code == 200
    assert first.json() == second.json()


async def test_documentation(client: AsyncClient) -> None:
    docs = await client.get("/docs")
    assert docs.status_code == 200
    schema = await client.get("/openapi.json")

    assert schema.status_code == 200
    assert schema.json()["info"]["title"] == "SecureQuote"
    assert {"/", "/health", "/quote"} <= schema.json()["paths"].keys()


async def test_quote_logging_excludes_customer_data(
    client: AsyncClient, valid_quote: dict[str, object], caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.INFO, logger="app.main"):
        response = await client.post("/quote", json=valid_quote)

    assert response.status_code == 200
    messages = [record.getMessage() for record in caplog.records if record.name == "app.main"]
    assert messages == ["Demonstration quotation calculated"]


async def test_malformed_json(client: AsyncClient) -> None:
    response = await client.post(
        "/quote", content="{", headers={"Content-Type": "application/json"}
    )

    assert response.status_code == 422
    assert response.json()["detail"][0]["type"] == "json_invalid"
