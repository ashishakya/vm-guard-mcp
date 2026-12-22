"""Compares versions the way Composer and npm do."""

import re
from functools import lru_cache
from typing import Any

COMPOSER, NPM = "Packagist", "npm"  # as OSV.dev names them

_VERSION = re.compile(r"[vV=]?(\d{1,18})(?:\.(\d{1,18}))?(?:\.(\d{1,18}))?(?:\.(\d{1,18}))?(?:[-_.]?([A-Za-z0-9][0-9A-Za-z.-]*))?(?:\+[0-9A-Za-z.-]+)?")
_COMPOSER_STAGE = re.compile(r"(dev|alpha|a|beta|b|rc|patch|pl|p|stable)[.-]?(\d*)", re.IGNORECASE)
_STAGES = {"dev": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2, "rc": 3}

Version = tuple[tuple[int, ...], tuple[int, tuple[Any, ...]]]
STABLE = (1, ())


@lru_cache(maxsize=50_000)
def parse(ecosystem: str, text: str) -> Version | None:
    """A sortable key, or None if this is not a released version, such as dev-main."""
    match = _VERSION.fullmatch(text.strip())
    if not match:
        return None
    numbers = tuple(int(part or 0) for part in match.groups()[:4])
    suffix = match[5]
    if not suffix:
        return numbers, STABLE
    if ecosystem == COMPOSER:
        stage = _COMPOSER_STAGE.fullmatch(suffix)
        if not stage:
            return None
        name, number = stage[1].lower(), int(stage[2] or 0)
        if name == "stable":
            return numbers, STABLE
        if name in _STAGES:
            return numbers, (0, ((0, _STAGES[name], ""), (0, number, "")))
        return numbers, (2, (number,))  # a patch release comes after the stable one
    parts = suffix.split(".")
    return numbers, (0, tuple((0, int(p), "") if p.isdecimal() else (1, 0, p) for p in parts))


def is_stable(version: Version) -> bool:
    return version[1][0] >= 1


def line(version: Version) -> tuple[int, ...]:
    """Versions on the same line should be compatible. Below 1.0, each minor version is its own line."""
    major, minor = version[0][:2]
    return (major,) if major else (0, minor)


def lowest_allowed(ecosystem: str, constraint: str) -> str | None:
    """The lowest version that a constraint such as ^10.0 || ^11.0 names, or None if it names none."""
    found = []
    for alternative in re.split(r"\|\|?", constraint):
        match = re.match(r"\s*(?:\^|~>?|>=|=|v)?\s*v?(\d+(?:\.\d+){0,3}(?:-[0-9A-Za-z.-]+)?)(?:\.[*xX])*(?=$|[\s,@])", alternative)
        if not match:
            return None
        text = match[1] + ".0" * max(0, 2 - match[1].partition("-")[0].count("."))
        if "-" in match[1]:
            text = match[1]
        if (version := parse(ecosystem, text)) is None:
            return None
        found.append((version, text))
    return min(found)[1]


def matches(ecosystem: str, version: Version, constraint: str) -> bool | None:
    """Whether a Composer constraint, such as >=5.4,<5.4.59|>=6.0,<6.4.53, includes a version. None if it can't be told."""
    results = [_matches_all(ecosystem, version, part.strip()) for part in re.split(r"\|\|?", constraint)]
    return True if True in results else None if None in results else False


def _matches_all(ecosystem: str, version: Version, text: str) -> bool | None:
    if text == "*":
        return True
    if between := re.fullmatch(r"(\S+)\s+-\s+(\S+)", text):
        if between[2].count(".") < 2:
            return None
        text = f">={between[1]},<={between[2]}"
    conditions = [c for c in re.split(r"[,\s]+", re.sub(r"([<>=!])\s+", r"\1", text)) if c]
    results = []
    for condition in conditions:
        match = re.fullmatch(r"(>=|<=|<|>|==?|!=)?(.+)", condition)
        bound = parse(ecosystem, match[2]) if match else None
        if match is None or bound is None:
            return None
        results.append({
            ">=": version >= bound, "<=": version <= bound, "<": version < bound, ">": version > bound, "!=": version != bound,
        }.get(match[1], version == bound))
    return all(results) if results else None
