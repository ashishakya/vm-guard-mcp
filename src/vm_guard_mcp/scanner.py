"""Combines the installed packages with what is known about them. report.py turns the result into text for Claude."""

import re
from datetime import date
from typing import Any

from . import report
from .advisories import Advisory, targets, without_duplicates
from .findings import Finding, Result
from .lockfiles import Dependencies, Package
from .lookups import LookupFailed, Lookups, Releases
from .projects import Projects
from .versions import COMPOSER, NPM, parse

FRAMEWORKS = {(COMPOSER, "laravel/framework"): ("Laravel", "laravel"), (NPM, "next"): ("Next.js", "nextjs")}


class ScanError(Exception):
    """The request can't be answered."""


class Scanner:
    def __init__(self, projects: Projects, lookups: Lookups) -> None:
        self.projects = projects
        self.lookups = lookups

    # Tools

    def list_projects(self) -> dict[str, Any]:
        apps, problems = self.projects.load()
        return report.projects(self.projects.names(), apps, problems)

    def scan_all(self, include_dev: bool = True) -> dict[str, Any]:
        results, warnings = self._scan(None, include_dev)
        return report.all_projects(results, warnings)

    def scan_project(self, project: str, min_severity: str = "low", include_dev: bool = True, limit: int = 25) -> dict[str, Any]:
        results, warnings = self._scan(project, include_dev)
        return report.one_project(project, results, warnings, min_severity, limit)

    def suggest_upgrades(self, project: str, include_dev: bool = True, limit: int = 25) -> dict[str, Any]:
        results, warnings = self._scan(project, include_dev)
        return report.upgrades(project, results, warnings, limit)

    def get_advisory(self, advisory_id: str) -> dict[str, Any]:
        advisory_id = advisory_id.strip()
        if not re.fullmatch(r"[A-Za-z]{2,12}(-[A-Za-z0-9]+){1,6}", advisory_id):
            raise ScanError("Give an advisory id such as GHSA-f9x3-7vq9-cph6 or CVE-2025-29927.")
        # GitHub's ids have a lowercase end, the others are all uppercase.
        prefix, _, rest = advisory_id.partition("-")
        advisory_id = f"GHSA-{rest.lower()}" if prefix.upper() == "GHSA" else advisory_id.upper()
        try:
            record = self.lookups.advisory(advisory_id)
        except LookupFailed as error:
            raise ScanError(f"The advisory could not be looked up: {error}. Try again later.") from error
        warnings: list[str] = []
        if record is None:
            if not (found := self.lookups.packagist_advisory(advisory_id)):
                raise ScanError(f"OSV.dev has no advisory {advisory_id}. If it came from an earlier scan, scan that project again first.")
            advisory = Advisory.from_packagist(found)
            exploited, likelihood = self._exploitation(advisory.cves, warnings)
            return report.packagist_advisory(found, advisory, exploited, likelihood, warnings)
        cves = [i for i in (record["id"], *(record.get("aliases") or [])) if i.startswith("CVE-")]
        exploited, likelihood = self._exploitation(cves, warnings)
        return report.advisory(record, cves, exploited, likelihood, warnings)

    # Scanning

    def _scan(self, project: str | None, include_dev: bool) -> tuple[list[Result], list[str]]:
        apps, warnings = self.projects.load(project)
        wanted = [
            (app, [(d, p) for d in app.dependencies for p in d.packages if include_dev or not p.dev]) for app in apps
        ]
        packages = [p for _, pairs in wanted for _, p in pairs]
        ids, failed = self.lookups.vulnerable(packages)
        if failed:
            warnings.append(f"NOT CHECKED: OSV.dev did not answer for {len(failed)} package version(s). They may be vulnerable.")
        composer = {p.name for p in packages if p.ecosystem == COMPOSER}
        packagist, silent = self.lookups.packagist_advisories(composer)
        if silent:
            warnings.append(f"NOT FULLY CHECKED: Packagist did not answer for {len(silent)} Composer package(s), so recent problems may be missing.")
        extra = {(COMPOSER, name): [Advisory.from_packagist(r) for r in records] for name, records in packagist.items()}

        def affected(package: Package) -> bool:
            version = parse(package.ecosystem, package.version)
            assert version is not None  # others are in `unchecked`
            key = (package.ecosystem, package.name)
            return bool(ids.get((*key, package.version))) or any(a.affects(version) for a in extra.get(key, ()))

        vulnerable = {(p.ecosystem, p.name, p.version) for p in packages if affected(p)}
        names = sorted({key[:2] for key in vulnerable})
        known: dict[tuple[str, str], list[Advisory] | None] = {}
        for name, records in zip(names, self.lookups.each(lambda n: self.lookups.advisories(*n), names), strict=True):
            if isinstance(records, LookupFailed):
                known[name] = None
                warnings.append(f"The details of {name[1]} are incomplete, so no version is suggested: {records}.")
            else:
                known[name] = without_duplicates([*(Advisory(r, *name) for r in records), *extra.get(name, ())])
        releases = dict(zip(names, self.lookups.each(lambda n: self.lookups.releases(*n), names), strict=True))
        missing = sorted(name[1] for name in names if isinstance(releases[name], LookupFailed))
        if missing:
            warnings.append(f"No version could be suggested for {', '.join(missing[:20])}: the package registry did not answer.")

        results = []
        for app, pairs in wanted:
            result = Result(app)
            for dependencies in app.dependencies:
                result.not_checked.update(dependencies.unchecked)
            for dependencies, package in pairs:
                key = (package.ecosystem, package.name, package.version)
                if key in failed:
                    result.not_checked[package.name] = "OSV.dev did not answer"
                elif package.ecosystem == COMPOSER and package.name in silent:
                    result.not_checked[package.name] = "Packagist did not answer, so recent problems may be missing"
                else:
                    result.checked += 1
                if key in vulnerable:
                    name = key[:2]
                    finding = self._finding(package, dependencies, ids.get(key, set()), known[name], extra.get(name, []), releases[name])
                    if finding:
                        result.findings.append(finding)
            result.support = self._support(result, warnings)
            results.append(result)

        cves = {cve for result in results for f in result.findings for a in f.advisories for cve in a.cves}
        exploited, likelihood = self._exploitation(cves, warnings)
        for result in results:
            for finding in result.findings:
                finding.exploited = {c for a in finding.advisories for c in a.cves} & (exploited or set())
                finding.exploited_known = exploited is not None
                finding.likelihood = likelihood
            result.findings.sort(key=Finding.order)
            for rank, finding in enumerate(result.findings, 1):
                finding.rank = rank
        return results, warnings

    def _finding(
        self,
        package: Package,
        dependencies: Dependencies,
        ids: set[str],
        known: list[Advisory] | None,
        extra: list[Advisory],
        releases: Any,
    ) -> Finding | None:
        installed = parse(package.ecosystem, package.version)
        assert installed is not None  # others are in `unchecked`
        if known is None:  # it is vulnerable, but the details could not be loaded
            bare = [Advisory({"id": i, "summary": "The details could not be loaded."}, package.ecosystem, package.name) for i in ids]
            return Finding(package, dependencies.manager, without_duplicates([*bare, *(a for a in extra if a.affects(installed))]))
        affecting = [a for a in known if ids & {a.id, *a.aliases} or a.affects(installed)]
        if not affecting:
            return None  # every advisory was withdrawn
        finding = Finding(package, dependencies.manager, affecting)
        if isinstance(releases, Releases):
            finding.releases = releases
            finding.patch, finding.upgrade = targets(installed, affecting, known, releases.stable)
        return finding

    def _exploitation(self, cves: Any, warnings: list[str]) -> tuple[set[str] | None, dict[str, float]]:
        exploited, likelihood = None, {}
        if not cves:
            return set(), {}
        try:
            exploited = self.lookups.exploited()
        except LookupFailed as error:
            warnings.append(f"Not known whether these are exploited in attacks: {error}.")
        try:
            likelihood = self.lookups.likelihood(cves)
        except LookupFailed as error:
            warnings.append(f"The chance of exploitation is missing: {error}.")
        return exploited, likelihood

    def _support(self, result: Result, warnings: list[str]) -> list[dict[str, Any]]:
        found = []
        for dependencies in result.app.dependencies:
            for package in dependencies.packages:
                if not (framework := FRAMEWORKS.get((package.ecosystem, package.name))):
                    continue
                label, product = framework
                row = {"framework": label, "installed": package.version}
                version = parse(package.ecosystem, package.version)
                assert version is not None
                major, minor = version[0][:2]
                try:
                    lines = {str(release["name"]): release for release in self.lookups.support(product)}
                    release = lines.get(f"{major}.{minor}") or lines.get(str(major))
                    ends = release.get("eolFrom") if release else None
                    if ends:
                        over = date.fromisoformat(ends) <= date.today()
                        row["security_fixes"] = f"ended on {ends}" if over else f"until {ends}"
                        row["supported"] = not over
                    else:
                        row["security_fixes"] = "unknown"
                except (LookupFailed, KeyError, TypeError, ValueError, AttributeError):
                    row["security_fixes"] = "unknown: endoflife.date did not give a usable answer"
                found.append(row)
        return found
