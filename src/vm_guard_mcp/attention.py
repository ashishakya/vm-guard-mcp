"""One number, from 1 to 10, for how quickly a problem needs attention. README.md explains the points."""

import math
from dataclasses import dataclass
from typing import Any

SEVERITY_POINTS = {"critical": 7, "high": 5, "moderate": 3, "low": 1, "unknown": 5}  # unknown could be anything
LIKELIHOOD_POINTS = 2
PRODUCTION_POINTS = 1
EXPLOITED, EXPLOITED_DEV = 10.0, 9.5
MAX_NOT_EXPLOITED = 9.4  # a problem that is used in attacks always comes first
LEVELS = ((8, "fix now"), (6, "fix soon"), (4, "plan a fix"), (1, "low"))


@dataclass(frozen=True)
class Attention:
    score: float
    why: tuple[str, ...]

    @property
    def level(self) -> str:
        return next(level for least, level in LEVELS if self.score >= least)

    def show(self, rank: int | None = None) -> dict[str, Any]:
        return {**({"rank": rank} if rank else {}), "score": self.score, "level": self.level, "why": list(self.why)}


def attention(severity: str, exploited: bool | None, chance: float | None, dev: bool = False) -> Attention:
    """`exploited` and `chance` are None when they are not known."""
    points = SEVERITY_POINTS[severity] + (0 if dev else PRODUCTION_POINTS)
    # The root keeps small chances apart: most are below 5%.
    points += LIKELIHOOD_POINTS * math.sqrt(chance or 0)
    score = (EXPLOITED_DEV if dev else EXPLOITED) if exploited else min(MAX_NOT_EXPLOITED, round(points, 1))
    return Attention(score, (
        f"{severity} severity",
        {True: "used in attacks", False: "no known attacks", None: "not known whether it is used in attacks"}[exploited],
        "chance of attack in 30 days is unknown" if chance is None else f"{chance:.1%} chance of attack in 30 days",
        "development only" if dev else "not marked as development only",
    ))
