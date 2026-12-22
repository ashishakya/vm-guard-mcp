"""Asks public databases about packages. Only public package names, versions and advisory ids are sent."""

import threading
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx2

from .lockfiles import Package
from .versions import COMPOSER, NPM, Version, is_stable, parse

OSV = "https://api.osv.dev/v1"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
PACKAGIST = "https://packagist.org/api/security-advisories/"
EPSS = "https://api.first.org/data/v1/epss"
END_OF_LIFE = "https://endoflife.date/api/v1/products"
HOUR = 3600
BATCH = 500
MAX_PAGES = 20


class LookupFailed(Exception):
    """A source did not answer, so nothing is known: this never means that a package is safe."""


@dataclass(frozen=True)
class Release:
    version: Version
    text: str
    needs: str | None  # the PHP or Node.js version it asks for


@dataclass(frozen=True)
class Releases:
    stable: tuple[Release, ...]  # lowest first
    abandoned: str | None  # what to know about it, if its authors stopped maintaining it


class Lookups:
    def __init__(self, transport: httpx2.BaseTransport | None = None, lifetime: float = 6 * HOUR) -> None:
        self._http = httpx2.Client(transport=transport, timeout=30)  # the transport is replaced in tests
        self._lifetime = lifetime
        self._cache: dict[Any, tuple[float, Any]] = {}
        self._lock = threading.Lock()

    # Vulnerabilities

    def vulnerable(self, packages: Iterable[Package]) -> tuple[dict[tuple[str, str, str], set[str]], set[tuple[str, str, str]]]:
        """Advisory ids by package version, and the package versions that could not be checked."""
        found: dict[tuple[str, str, str], set[str]] = {}
        unknown: list[tuple[str, str, str]] = []
        for key in dict.fromkeys((p.ecosystem, p.name, p.version) for p in packages):
            ids = self._cached(("ids", key))
            if ids is None:
                unknown.append(key)
            else:
                found[key] = ids
        failed: set[tuple[str, str, str]] = set()
        batches = [unknown[i : i + BATCH] for i in range(0, len(unknown), BATCH)]
        for batch, answer in zip(batches, self._each(self._ask_batch, batches), strict=True):
            if isinstance(answer, LookupFailed):
                failed.update(batch)
                continue
            for key, ids in answer.items():
                self._remember(("ids", key), ids)
                found[key] = ids
        return found, failed

    def _ask_batch(self, keys: list[tuple[str, str, str]]) -> dict[tuple[str, str, str], set[str]]:
        found: dict[tuple[str, str, str], set[str]] = {key: set() for key in keys}
        waiting = [(key, None) for key in keys]
        for _ in range(MAX_PAGES):
            queries = [
                {"package": {"ecosystem": key[0], "name": key[1]}, "version": key[2], **({"page_token": page} if page else {})}
                for key, page in waiting
            ]
            results = self._json("POST", f"{OSV}/querybatch", json={"queries": queries}).get("results")
            if not isinstance(results, list) or len(results) != len(waiting):
                raise LookupFailed("OSV.dev sent an unexpected reply")
            following = []
            for (key, _page), result in zip(waiting, results, strict=True):
                found[key].update(v["id"] for v in (result or {}).get("vulns") or [])
                if page := (result or {}).get("next_page_token"):
                    following.append((key, page))
            waiting = following
            if not waiting:
                return found
        raise LookupFailed("OSV.dev sent too many pages")

    def advisories(self, ecosystem: str, name: str) -> list[dict[str, Any]]:
        """Every advisory about a package, whatever the version."""

        def ask() -> list[dict[str, Any]]:
            query: dict[str, Any] = {"package": {"ecosystem": ecosystem, "name": name}}
            records: list[dict[str, Any]] = []
            for _ in range(MAX_PAGES):
                reply = self._json("POST", f"{OSV}/query", json=query)
                records += reply.get("vulns") or []
                if not (page := reply.get("next_page_token")):
                    return [record for record in records if not record.get("withdrawn")]
                query["page_token"] = page
            raise LookupFailed("OSV.dev sent too many pages")

        return self._once(("advisories", ecosystem, name), ask)

    def packagist_advisories(self, names: Iterable[str]) -> tuple[dict[str, list[dict[str, Any]]], set[str]]:
        """Packagist's own advisories by package, and the packages it did not answer for.

        They often appear here days or weeks before OSV.dev has them.
        """
        found: dict[str, list[dict[str, Any]]] = {}
        missing = []
        for name in sorted(set(names)):
            records = self._cached(("packagist", name))
            if records is None:
                missing.append(name)
            else:
                found[name] = records

        def ask(batch: list[str]) -> dict[str, list[dict[str, Any]]]:
            # With no advisories at all, the reply holds an empty list instead of an object.
            reply = self._json("POST", PACKAGIST, data={"packages[]": batch}).get("advisories")
            if reply != [] and not isinstance(reply, dict):
                raise LookupFailed("packagist.org sent an unexpected reply")
            return {name: _records((reply or {}).get(name)) for name in batch}

        failed: set[str] = set()
        batches = [missing[i : i + BATCH] for i in range(0, len(missing), BATCH)]
        for batch, answer in zip(batches, self._each(ask, batches), strict=True):
            if isinstance(answer, LookupFailed):
                failed.update(batch)
                continue
            for name, records in answer.items():
                self._remember(("packagist", name), records)
            found.update(answer)
        return found, failed

    def packagist_advisory(self, advisory_id: str) -> dict[str, Any] | None:
        """An advisory from an earlier scan. Packagist can't be asked for one by id."""
        with self._lock:
            entries = [value for key, (_, value) in self._cache.items() if key[0] == "packagist"]
        for record in (record for records in entries for record in records):
            if advisory_id in (record["advisoryId"], record.get("cve"), *(s.get("remoteId") for s in record.get("sources") or [])):
                return record
        return None

    def advisory(self, advisory_id: str) -> dict[str, Any] | None:
        return self._once(("advisory", advisory_id), lambda: self._json("GET", f"{OSV}/vulns/{quote(advisory_id, safe='')}", missing={})) or None

    def exploited(self) -> set[str]:
        """CVE ids that CISA knows are used in attacks."""
        return self._once("kev", lambda: {v["cveID"] for v in self._json("GET", KEV)["vulnerabilities"]})

    def likelihood(self, cves: Iterable[str]) -> dict[str, float]:
        """The EPSS chance, from 0 to 1, that each CVE is exploited in the next 30 days."""
        found: dict[str, float] = {}
        missing = []
        for cve in sorted(set(cves)):
            value = self._cached(("epss", cve))
            if value is None:
                missing.append(cve)
            else:
                found[cve] = value

        def ask(batch: list[str]) -> dict[str, float]:
            reply = self._json("GET", EPSS, params={"cve": ",".join(batch), "limit": "100"})
            return {row["cve"]: float(row["epss"]) for row in reply["data"]}

        for answer in self._each(ask, [missing[i : i + 80] for i in range(0, len(missing), 80)]):
            if isinstance(answer, LookupFailed):
                raise answer
            for cve, value in answer.items():
                self._remember(("epss", cve), value)
            found.update(answer)
        return found

    # Versions

    def releases(self, ecosystem: str, name: str) -> Releases:
        ask = self._packagist if ecosystem == COMPOSER else self._npm
        return self._once(("releases", ecosystem, name), lambda: ask(name))

    def _packagist(self, name: str) -> Releases:
        entries = self._json("GET", f"https://repo.packagist.org/p2/{quote(name)}.json")["packages"][name]
        releases, full, newest = [], {}, None
        for entry in entries:
            # Each entry holds only what differs from the one before it.
            full = {key: value for key, value in {**full, **entry}.items() if value != "__unset"}
            newest = newest or full
            releases.append((full["version"], (full.get("require") or {}).get("php")))
        abandoned = (newest or {}).get("abandoned")
        advice = f"Abandoned. Its authors suggest {abandoned}." if isinstance(abandoned, str) else "Abandoned by its authors."
        return Releases(_sorted(COMPOSER, releases), advice if abandoned else None)

    def _npm(self, name: str) -> Releases:
        # The short form of the document, without the readme and other large parts.
        headers = {"Accept": "application/vnd.npm.install-v1+json"}
        reply = self._json("GET", f"https://registry.npmjs.org/{quote(name, safe='@')}", headers=headers)
        versions = reply["versions"]
        releases = []
        for version, entry in versions.items():
            engines = entry.get("engines")
            releases.append((version, engines.get("node") if isinstance(engines, dict) else None))
        latest = versions.get(reply.get("dist-tags", {}).get("latest"), {})
        return Releases(_sorted(NPM, releases), "Deprecated by its authors." if latest.get("deprecated") else None)

    def support(self, product: str) -> list[dict[str, Any]]:
        """The release lines of a product, with the dates their support ends."""
        return self._once(("support", product), lambda: self._json("GET", f"{END_OF_LIFE}/{product}")["result"]["releases"])

    # Shared

    def each(self, ask: Callable[[Any], Any], items: Iterable[Any]) -> list[Any]:
        """Asks several things at once. A lookup that fails gives its LookupFailed instead of an answer."""
        return self._each(ask, list(items))

    def _each(self, ask: Callable[[Any], Any], items: list[Any]) -> list[Any]:
        def attempt(item: Any) -> Any:
            try:
                return ask(item)
            except LookupFailed as error:
                return error

        if not items:
            return []
        with ThreadPoolExecutor(max_workers=8) as pool:
            return list(pool.map(attempt, items))

    def _json(self, method: str, url: str, missing: Any = None, **options: Any) -> dict[str, Any]:
        host = httpx2.URL(url).host
        problem = ""
        for attempt in range(3):
            if attempt:
                time.sleep(attempt)
            try:
                response = self._http.request(method, url, **options)
            except httpx2.HTTPError as error:
                problem = f"{host} could not be reached ({type(error).__name__})"
                continue
            if response.status_code == 200:
                try:
                    data = response.json()
                except ValueError as error:
                    raise LookupFailed(f"{host} sent an unexpected reply") from error
                if not isinstance(data, dict):
                    raise LookupFailed(f"{host} sent an unexpected reply")
                return data
            if response.status_code == 404 and missing is not None:
                return missing
            problem = f"{host} answered with HTTP {response.status_code}"
            if response.status_code != 429 and response.status_code < 500:
                break
        raise LookupFailed(problem)

    def _once(self, key: Any, ask: Callable[[], Any]) -> Any:
        if (value := self._cached(key)) is None:
            try:
                value = ask()
            except (KeyError, TypeError, ValueError, AttributeError) as error:
                raise LookupFailed(f"A source sent an unexpected reply ({type(error).__name__})") from error
            self._remember(key, value)
        return value

    def _cached(self, key: Any) -> Any:
        with self._lock:
            expires, value = self._cache.get(key, (0.0, None))
        return value if expires > time.monotonic() else None

    def _remember(self, key: Any, value: Any) -> None:
        now = time.monotonic()
        with self._lock:
            if len(self._cache) >= 50_000:
                self._cache = {k: v for k, v in self._cache.items() if v[0] > now}
            if len(self._cache) >= 50_000:
                self._cache.clear()
            self._cache[key] = (now + self._lifetime, value)


def _sorted(ecosystem: str, releases: Iterable[tuple[str, str | None]]) -> tuple[Release, ...]:
    found = [Release(v, text, needs) for text, needs in releases if (v := parse(ecosystem, text)) and is_stable(v)]
    return tuple(sorted(found, key=lambda release: release.version))


def _records(value: Any) -> list[dict[str, Any]]:
    """The entries come as a list, or as an object with numbers as keys."""
    records = list(value.values()) if isinstance(value, dict) else value or []
    if not all(isinstance(r, dict) and {"advisoryId", "affectedVersions", "packageName"} <= r.keys() for r in records):
        raise LookupFailed("packagist.org sent an unexpected reply")
    return records
