"""Combines the installed packages with what is known about them, into findings and suggestions."""

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import date
from typing import Any

from .advisories import SEVERITIES, Advisory, Target, fixed_in, severity, targets, without_duplicates
from .attention import Attention, attention
from .lockfiles import Dependencies, Package
from .lookups import LookupFailed, Lookups, Releases
from .projects import App, Projects
from .versions import COMPOSER, NPM, parse

FRAMEWORKS = {(COMPOSER, "laravel/framework"): ("Laravel", "laravel"), (NPM, "next"): ("Next.js", "nextjs")}
MAX_ADVISORIES = 10
MAX_UNCHECKED = 30
MAX_FIRST = 10
NOT_RUN = "Suggestions only: nothing was changed or run. A person should review and run any command."


class ScanError(Exception):
    """The request can't be answered."""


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


class Scanner:
    def __init__(self, projects: Projects, lookups: Lookups) -> None:
        self.projects = projects
        self.lookups = lookups

    # Tools

    def list_projects(self) -> dict[str, Any]:
        apps, problems = self.projects.load()
        listed = []
        for name in self.projects.names():
            own = [app for app in apps if app.project == name]
            listed.append({"project": name, "apps": [_describe(app) for app in own]} if own else
                          {"project": name, "apps": [], "note": "No composer.json or package.json was found."})
        return _clean({"projects": listed, "problems": problems})

    def scan_all(self, include_dev: bool = True) -> dict[str, Any]:
        results, warnings = self._scan(None, include_dev)
        results.sort(key=lambda r: (r.findings[0].order() if r.findings else (1,), r.app.path))
        rows = []
        for result in results:
            rows.append(_clean({
                "project": result.app.project,
                "app": result.app.path,
                "status": _status(result),
                "vulnerable_packages": len(result.findings),
                "by_worst_severity": _count(finding.worst for finding in result.findings),
                "highest_score": result.findings[0].attention.score if result.findings else None,
                "by_attention": _levels(result.findings),
                "exploited_in_attacks": sorted({f.package.name for f in result.findings if f.exploited}),
                "most_urgent": [
                    f"{f.package.name} {f.package.version} (score {f.attention.score}, {f.attention.level}, {f.worst}{', development only' if f.package.dev else ''})"
                    for f in result.findings[:5]
                ],
                "packages_checked": result.checked,
                "packages_not_checked": len(result.not_checked),
                "support": result.support,
                "problems": result.app.problems,
            }))
        return _clean({"apps": rows, "warnings": warnings, "next": "Use scan_project or suggest_upgrades for the details of one project."})

    def scan_project(self, project: str, min_severity: str = "low", include_dev: bool = True, limit: int = 25) -> dict[str, Any]:
        results, warnings = self._scan(project, include_dev)
        return _clean({
            "project": project,
            "needs_attention_first": _first(results),
            "apps": [self._report(result, min_severity, limit) for result in results],
            "note": None if results else "No composer.json or package.json was found, so nothing was checked.",
            "warnings": warnings,
        })

    def suggest_upgrades(self, project: str, include_dev: bool = True, limit: int = 25) -> dict[str, Any]:
        results, warnings = self._scan(project, include_dev)
        apps = []
        for result in results:
            shown = result.findings[:limit]
            apps.append(_clean({
                "app": result.app.path,
                "status": _status(result),
                "support": result.support,
                "suggestions": [_suggestion(finding) for finding in shown],
                "more_not_shown": len(result.findings) - len(shown),
                "problems": result.app.problems,
            }))
        return _clean({
            "project": project,
            "important": NOT_RUN,
            "needs_attention_first": _first(results),
            "apps": apps,
            "note": None if results else "No composer.json or package.json was found, so nothing was checked.",
            "warnings": warnings,
        })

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
            return _clean({
                "id": advisory.id,
                "aliases": advisory.aliases,
                "summary": found.get("title"),
                "severity": advisory.severity,
                "attention": _alone(advisory.severity, exploited, likelihood, advisory.cves),
                "published": str(found.get("reportedAt") or "")[:10],
                "exploited_in_attacks": None if exploited is None else bool(exploited & set(advisory.cves)),
                "chance_of_exploitation_30_days": max(likelihood.values(), default=None),
                "packages": [{"ecosystem": COMPOSER, "name": found["packageName"], "affected_versions": found["affectedVersions"]}],
                "references": [found.get("link")],
                "note": "Only Packagist has this advisory so far, so there is no longer description.",
                "warnings": warnings,
            })
        cves = [i for i in (record["id"], *(record.get("aliases") or [])) if i.startswith("CVE-")]
        exploited, likelihood = self._exploitation(cves, warnings)
        packages = {(p["ecosystem"], p["name"]) for a in record.get("affected") or [] if (p := a.get("package")) and "name" in p}
        details = str(record.get("details") or "")
        return _clean({
            "id": record["id"],
            "aliases": record.get("aliases"),
            "withdrawn": record.get("withdrawn"),
            "summary": record.get("summary"),
            "severity": severity(record),
            "attention": _alone(severity(record), exploited, likelihood, cves),
            "cvss": [s.get("score") for s in record.get("severity") or []],
            "published": str(record.get("published") or "")[:10],
            "exploited_in_attacks": None if exploited is None else bool(exploited & set(cves)),
            "chance_of_exploitation_30_days": max(likelihood.values(), default=None),
            "packages": [
                {"ecosystem": e, "name": n, "fixed_in": fixed_in(record, e, n)} for e, n in sorted(packages)[:20] if e in (COMPOSER, NPM)
            ],
            "details": details[:6000] + (" [shortened]" if len(details) > 6000 else ""),
            "references": [r.get("url") for r in (record.get("references") or [])[:10]],
            "warnings": warnings,
        })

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

    # Output

    def _report(self, result: Result, min_severity: str, limit: int) -> dict[str, Any]:
        # An unknown severity is always shown, as it could be anything.
        allowed = {*SEVERITIES[: SEVERITIES.index(min_severity) + 1], "unknown"}
        matching = [f for f in result.findings if f.exploited or any(a.severity in allowed for a in f.advisories)]
        return _clean({
            **_describe(result.app),
            "status": _status(result),
            "support": result.support,
            "packages_checked": result.checked,
            "vulnerable_packages": len(result.findings),
            "by_worst_severity": _count(finding.worst for finding in result.findings),
            "by_attention": _levels(result.findings),
            "findings": [_details(finding) for finding in matching[:limit]],
            "more_not_shown": max(0, len(matching) - limit),
            "below_min_severity": len(result.findings) - len(matching),
            "not_checked": dict(sorted(result.not_checked.items())[:MAX_UNCHECKED]),
            "not_checked_total": len(result.not_checked),
        })


def _status(result: Result) -> str:
    if result.findings:
        return "vulnerable" if result.complete else "vulnerable, and not everything could be checked exactly"
    if not result.complete:
        return "no known vulnerabilities in what was checked, but not everything could be checked exactly"
    return "no known vulnerabilities"


def _describe(app: App) -> dict[str, Any]:
    return _clean({
        "app": app.path,
        "dependencies": [
            _clean({
                "file": d.source,
                "packages": len(d.packages),
                "estimated": "No lockfile: these are the lowest versions the constraints allow, not what is installed." if d.estimated else None,
            })
            for d in app.dependencies
        ],
        "problems": app.problems,
    })


def _where(package: Package) -> dict[str, Any]:
    more = len(package.via) - 5
    return {
        "package": package.name,
        "installed": package.version,
        "development_only": package.dev or None,
        "required_by": [*package.via[:5], *([f"and {more} more"] if more > 0 else [])],
    }


def _details(finding: Finding) -> dict[str, Any]:
    advisories = sorted(finding.advisories, key=lambda a: (-finding.attention_for(a).score, SEVERITIES.index(a.severity), a.id))
    return _clean({
        **_where(finding.package),
        "attention": _attention(finding),
        "severity": finding.worst,
        "advisories": [
            _clean({
                "id": a.id,
                "score": finding.attention_for(a).score,
                "cve": a.cves[0] if a.cves else None,
                "severity": a.severity,
                "summary": a.summary,
                "exploited_in_attacks": bool(finding.exploited & set(a.cves)) or None,
                "chance_of_exploitation_30_days": finding.chance(a),
            })
            for a in advisories[:MAX_ADVISORIES]
        ],
        "advisories_total": len(advisories),
        **_versions(finding),
    })


def _attention(finding: Finding) -> dict[str, Any]:
    return {**finding.attention.show(finding.rank), "because_of": finding.most_urgent.id}


def _alone(level: str, exploited: set[str] | None, likelihood: dict[str, float], cves: list[str]) -> dict[str, Any]:
    """For an advisory without a project, so it is not known whether the package is for development only."""
    used = None if exploited is None else bool(exploited & set(cves))
    found = attention(level, used, max(likelihood.values(), default=None)).show()
    return {**found, "why": found["why"][:-1], "note": "Counted as used in production. In a scan, development only packages score lower."}


def _first(results: list[Result]) -> list[dict[str, Any]]:
    """The most urgent packages of all apps together, in short."""
    pairs = sorted(((f, r.app.path) for r in results for f in r.findings), key=lambda pair: (pair[0].order(), pair[1]))
    same: dict[tuple[str, str, str], list[tuple[Finding, str]]] = {}
    for finding, app in pairs:  # a package that several apps use gets one row
        same.setdefault((finding.package.ecosystem, finding.package.name, finding.package.version), []).append((finding, app))
    rows = []
    for rank, group in enumerate(list(same.values())[:MAX_FIRST], 1):
        finding = group[0][0]
        target = finding.upgrade or finding.patch
        rows.append(_clean({
            "rank": rank,
            "score": finding.attention.score,
            "level": finding.attention.level,
            "package": finding.package.name,
            "installed": finding.package.version,
            "apps": list(dict.fromkeys(app for _, app in group)),
            "problem": finding.most_urgent.summary,
            "move_to": target.release.text.removeprefix("v") if target else None,
        }))
    return rows


def _levels(findings: list[Finding]) -> dict[str, int]:
    return dict(Counter(finding.attention.level for finding in findings))  # findings are sorted, so the levels are too


def _versions(finding: Finding) -> dict[str, Any]:
    total = len(finding.advisories)

    def show(target: Target | None) -> dict[str, Any] | None:
        if target is None:
            return None
        needs = "PHP" if finding.package.ecosystem == COMPOSER else "Node.js"
        return _clean({
            "version": target.release.text.removeprefix("v"),
            "result": "fixes everything known" if not target.remaining else f"leaves {len(target.remaining)} of {total} known problems",
            "still_open": [a.id for a in target.remaining[:MAX_ADVISORIES]],
            "needs": f"{needs} {target.release.needs}" if target.release.needs else None,
        })

    if finding.releases is None:
        note = "No version can be suggested, because a lookup failed. See warnings."
    elif not finding.patch and not finding.upgrade:
        note = "No released version fixes this. Consider replacing the package."
    else:
        note = None
    return {
        "patch_version": show(finding.patch),
        "required_upgrade": show(finding.upgrade),
        "maintenance": finding.releases.abandoned if finding.releases else None,
        "note": note,
    }


def _suggestion(finding: Finding) -> dict[str, Any]:
    package = finding.package
    row = {**_where(package), "attention": _attention(finding), "severity": finding.worst, "exploited_in_attacks": bool(finding.exploited) or None, **_versions(finding)}
    for key, target in (("patch_version", finding.patch), ("required_upgrade", finding.upgrade)):
        if target and package.direct:
            row[key]["command"] = _command(finding, target)
        elif target and key == "patch_version" and (command := _indirect_command(finding)):
            row[key]["command"] = command
            row[key]["how"] = "This works only if the packages in required_by allow the new version. If not, update those first."
        elif target:
            row[key]["how"] = "Update the packages in required_by to releases that use this version or a later one."
    if finding.upgrade:
        row["upgrade_note"] = "A new major version can need code changes. Follow the package's upgrade guide, one major version at a time, and test."
    return _clean(row)


def _command(finding: Finding, target: Target) -> str:
    name, version, dev = finding.package.name, target.release.text.removeprefix("v"), finding.package.dev
    if finding.package.alias:  # installed under another name
        name = f"{finding.package.alias}@npm:{name}"
    return {
        "composer": f"composer require {'--dev ' if dev else ''}{name}:^{version} --with-all-dependencies",
        "npm": f"npm install {'--save-dev ' if dev else ''}{name}@{version}",
        "yarn": f"yarn add {'--dev ' if dev else ''}{name}@{version}",
        "yarn-berry": f"yarn add {'--dev ' if dev else ''}{name}@{version}",
        "pnpm": f"pnpm add {'--save-dev ' if dev else ''}{name}@{version}",
    }[finding.manager]


def _indirect_command(finding: Finding) -> str | None:
    name = finding.package.name
    return {
        "composer": f"composer update {name} --with-all-dependencies",
        "npm": f"npm update {name}",
        "yarn-berry": f"yarn up --recursive {name}",
        "pnpm": f"pnpm update {name} --depth Infinity",
    }.get(finding.manager)


def _count(severities: Any) -> dict[str, int]:
    counts = Counter(severities)
    return {s: counts[s] for s in SEVERITIES if counts[s]}


def _clean(row: dict[str, Any]) -> dict[str, Any]:
    """Leaves out what is empty, but keeps False and 0."""
    return {key: value for key, value in row.items() if value is not None and value != [] and value != {} and value != ""}
