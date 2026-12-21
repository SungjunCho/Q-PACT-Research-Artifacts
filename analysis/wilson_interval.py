"""Small-sample interval helpers for closed-lab binary outcomes."""
from __future__ import annotations

import math
from typing import Any


def wilson_interval(successes: int, n: int, z: float = 1.96) -> dict[str, Any]:
    """Wilson score interval for a binomial proportion.

    Closed-lab attack counts are small, so a point rate alone overstates precision.
    """
    if n <= 0:
        return {"n": n, "successes": successes, "rate": None, "low": None, "high": None}
    phat = successes / n
    z2 = z * z
    denom = 1.0 + z2 / n
    centre = phat + z2 / (2.0 * n)
    margin = z * math.sqrt((phat * (1.0 - phat) + z2 / (4.0 * n)) / n)
    return {
        "n": n,
        "successes": successes,
        "rate": phat,
        "low": max(0.0, (centre - margin) / denom),
        "high": min(1.0, (centre + margin) / denom),
        "method": "wilson",
        "z": z,
    }
