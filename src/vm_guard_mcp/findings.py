"""What a scan finds: the vulnerable packages of each app."""

from dataclasses import dataclass, field
from typing import Any

from .advisories import SEVERITIES, Advisory, Target
from .attention import Attention, attention
from .lockfiles import Package
from .lookups import Releases
from .projects import App


@dataclass
class Finding:
    """A vulnerable package in one app."""

    package: Package
    manager: str
    advisories: list[Advisory]
    exploited: set[str] = field(default_factory=set)  # CVE ids
    exploited_known: bool = True  # False when the list of attacks could not be loaded
    likelihood: dict[str, float] = field(default_factory=dict)
    rank: int = 0  # 1 is the most urgent in its app
    patch: Target | None = None
    upgrade: Target | None = None
    releases: Releases | None = None

    @property
    def worst(self) -> str:
        return min((a.severity for a in self.advisories), key=SEVERITIES.index)

    def chance(self, advisory: Advisory) -> float | None:
        return max((self.likelihood[cve] for cve in advisory.cves if cve in self.likelihood), default=None)

    def attention_for(self, advisory: Advisory) -> Attention:
        exploited = bool(self.exploited & set(advisory.cves)) if self.exploited_known else None
        return attention(advisory.severity, exploited, self.chance(advisory), self.package.dev)

    @property
    def most_urgent(self) -> Advisory:
        return min(self.advisories, key=lambda a: (-self.attention_for(a).score, SEVERITIES.index(a.severity), a.id))

    @property
    def attention(self) -> Attention:
        """A package needs as much attention as its most urgent advisory."""
        return self.attention_for(self.most_urgent)

    def order(self) -> tuple[Any, ...]:
        """Most urgent first. With the same score, the package with more problems."""
        package = self.package
        return (-self.attention.score, SEVERITIES.index(self.worst), -len(self.advisories), package.name, package.version)


@dataclass
class Result:
    app: App
    findings: list[Finding] = field(default_factory=list)
    checked: int = 0
    not_checked: dict[str, str] = field(default_factory=dict)
    support: list[dict[str, Any]] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        blocked = any(problem.startswith("NOT CHECKED") for problem in self.app.problems)
        return not self.not_checked and not blocked and not any(d.estimated for d in self.app.dependencies)
