"""Works out which versions an advisory affects, how bad it is, and which version to move to."""

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from .lookups import Release
from .versions import COMPOSER, Version, line, matches, parse

SEVERITIES = ("critical", "high", "moderate", "low", "unknown")


class Advisory:
    """One advisory, for one package."""

    def __init__(self, record: dict[str, Any], ecosystem: str, name: str) -> None:
        self.id = str(record["id"])
        self.aliases = [str(alias) for alias in record.get("aliases") or []]
        self.summary = str(record.get("summary") or record.get("details") or "")[:200]
        self.severity = severity(record)
        self.cves = [i for i in (self.id, *self.aliases) if i.startswith("CVE-")]
        self._versions: set[Version | None] = set()
        self._ranges: list[list[tuple[Version, str]]] = []
        self._constraint: str | None = None  # Packagist gives this instead of ranges
        self._same: list[Advisory] = []  # the same problem, as other databases describe it
        self.unclear = False  # a range that can't be compared counts as affected
        for affected in record.get("affected") or []:
            package = affected.get("package") or {}
            if package.get("ecosystem") != ecosystem or str(package.get("name")).lower() != name.lower():
                continue
            self._versions |= {parse(ecosystem, str(v)) for v in affected.get("versions") or []} - {None}
            for span in affected.get("ranges") or []:
                if span.get("type") not in ("SEMVER", "ECOSYSTEM"):
                    continue
                events = []
                for event in span.get("events") or []:
                    for kind, text in event.items():
                        if kind == "limit":
                            continue
                        if (version := parse(ecosystem, str(text))) is None:
                            self.unclear = True
                        else:
                            events.append((version, kind))
                # For equal versions, "introduced" goes last, so that the range starts there.
                self._ranges.append(sorted(events, key=lambda e: (e[0], e[1] == "introduced")))

    @classmethod
    def from_packagist(cls, record: dict[str, Any]) -> "Advisory":
        others = [source.get("remoteId") for source in record.get("sources") or []]
        others = [i for i in (record.get("cve"), *others) if i and re.fullmatch(r"(CVE|GHSA)-[\w-]+", i)]
        shared = {"summary": record.get("title"), "database_specific": {"severity": record.get("severity")}}
        # GitHub's id is better known than Packagist's own.
        ids = sorted({record["advisoryId"], *others}, key=lambda i: (not i.startswith("GHSA-"), i))
        advisory = cls({"id": ids[0], "aliases": ids[1:], **shared}, COMPOSER, record["packageName"])
        advisory._constraint = str(record["affectedVersions"])
        return advisory

    def add(self, other: "Advisory") -> None:
        """Joins another description of the same problem. A version is affected if either says so."""
        self._same.append(other)
        self.aliases += [i for i in (other.id, *other.aliases) if i not in (self.id, *self.aliases)]
        self.cves += [cve for cve in other.cves if cve not in self.cves]
        self.severity = min(self.severity, other.severity, key=SEVERITIES.index)

    def affects(self, version: Version) -> bool:
        if any(other.affects(version) for other in self._same):
            return True
        if self._constraint is not None:
            return matches(COMPOSER, version, self._constraint) is not False
        if self.unclear or version in self._versions:
            return True
        for events in self._ranges:
            inside = False
            for at, kind in events:
                if kind == "introduced" and version >= at:
                    inside = True
                elif (kind == "fixed" and version >= at) or (kind == "last_affected" and version > at):
                    inside = False
            if inside:
                return True
        return False


def severity(record: dict[str, Any]) -> str:
    if str(record.get("id")).startswith("MAL-"):
        return "critical"  # the package itself is malware
    value = str((record.get("database_specific") or {}).get("severity") or "").lower()
    value = "moderate" if value == "medium" else value
    return value if value in SEVERITIES else "unknown"


def without_duplicates(advisories: Iterable[Advisory]) -> list[Advisory]:
    """Joins the advisories that describe the same problem. GitHub's text is preferred."""
    kept: list[Advisory] = []
    for advisory in sorted(advisories, key=lambda a: (not a.id.startswith("GHSA-"), a.id)):
        names = {advisory.id, *advisory.aliases}
        if same := next((other for other in kept if names & {other.id, *other.aliases}), None):
            same.add(advisory)
        else:
            kept.append(advisory)
    return kept


@dataclass(frozen=True)
class Target:
    """A version to move to, and the advisories that would still apply there."""

    release: Release
    remaining: tuple[Advisory, ...]


def targets(
    installed: Version, affecting: list[Advisory], known: list[Advisory], releases: Iterable[Release]
) -> tuple[Target | None, Target | None]:
    """The patch version and the required upgrade. The second is None when the first fixes everything."""
    same, higher = [], []
    for release in releases:
        if release.version > installed:
            (same if line(release.version) == line(installed) else higher).append(release)
    patch = _best(same, known, len(affecting))
    if patch and not patch.remaining:
        return patch, None
    return patch, _best(higher, known, len(patch.remaining) if patch else len(affecting))


def _best(releases: list[Release], known: list[Advisory], below: int) -> Target | None:
    """The lowest version with the fewest advisories, if that is fewer than `below`."""
    best = None
    for release in releases:  # lowest first
        remaining = tuple(advisory for advisory in known if advisory.affects(release.version))
        if len(remaining) < below:
            best, below = Target(release, remaining), len(remaining)
            if not remaining:
                break
    return best


def fixed_in(record: dict[str, Any], ecosystem: str, name: str) -> list[str]:
    found = {
        str(event["fixed"])
        for affected in record.get("affected") or []
        if (affected.get("package") or {}).get("ecosystem") == ecosystem
        and str((affected.get("package") or {}).get("name")).lower() == name.lower()
        for span in affected.get("ranges") or []
        for event in span.get("events") or []
        if "fixed" in event and span.get("type") != "GIT"
    }
    return sorted(found, key=lambda text: parse(ecosystem, text) or parse(COMPOSER, "0"))  # type: ignore[arg-type,return-value]
