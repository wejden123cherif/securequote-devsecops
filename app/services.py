"""Deterministic demonstration pricing; not real insurance underwriting."""

from decimal import ROUND_HALF_UP, Decimal

from app.schemas import Coverage, QuoteRequest

BASE_RATE = Decimal("0.03")
COVERAGE_MULTIPLIERS: dict[Coverage, Decimal] = {
    "basic": Decimal("1.00"),
    "standard": Decimal("1.25"),
    "premium": Decimal("1.50"),
}


def calculate_annual_premium(quote: QuoteRequest) -> Decimal:
    """Calculate an illustrative premium from a validated request, in EUR."""
    if quote.age < 25:
        age_multiplier = Decimal("1.50")
    elif quote.age <= 65:
        age_multiplier = Decimal("1.00")
    else:
        age_multiplier = Decimal("1.20")

    premium = (
        Decimal(str(quote.vehicle_value))
        * BASE_RATE
        * age_multiplier
        * COVERAGE_MULTIPLIERS[quote.coverage]
    )
    return premium.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
