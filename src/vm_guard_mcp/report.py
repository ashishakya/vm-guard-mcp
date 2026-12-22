"""Turns what a scan found into the answers of the tools."""

from collections import Counter
from typing import Any

from .advisories import SEVERITIES, Advisory, Target, fixed_in, severity
from .attention import attention
from .findings import Finding, Result
from .lockfiles import Package
from .projects import App
from .versions import COMPOSER, NPM

MAX_ADVISORIES = 10
MAX_UNCHECKED = 30
MAX_FIRST = 10
NOT_RUN = "Suggestions only: nothing was changed or run. A person should review and run any command."

# One function for each tool


def projects(names: list[str], apps: list[App], problems: list[str]) -> dict[str, Any]:
    listed = []
    for name in names:
        own = [app for app in apps if app.project == name]
        listed.append({"project": name, "apps": [_describe(app) for app in own]} if own else
                      {"project": name, "apps": [], "note": "No composer.json or package.json was found."})
    return _clean({"projects": listed, "problems": problems})


def all_projects(results: list[Result], warnings: list[str]) -> dict[str, Any]:
    """A short summary of each app, most urgent first."""
    results = sorted(results, key=lambda r: (r.findings[0].order() if r.findings else (1,), r.app.path))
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


def one_project(project: str, results: list[Result], warnings: list[str], min_severity: str, limit: int) -> dict[str, Any]:
    return _clean({
        "project": project,
        "needs_attention_first": _first(results),
        "apps": [_app(result, min_severity, limit) for result in results],
        "note": None if results else "No composer.json or package.json was found, so nothing was checked.",
        "warnings": warnings,
    })


def upgrades(project: str, results: list[Result], warnings: list[str], limit: int) -> dict[str, Any]:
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


def packagist_advisory(
    found: dict[str, Any], advisory: Advisory, exploited: set[str] | None, likelihood: dict[str, float], warnings: list[str]
) -> dict[str, Any]:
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


def advisory(
    record: dict[str, Any], cves: list[str], exploited: set[str] | None, likelihood: dict[str, float], warnings: list[str]
) -> dict[str, Any]:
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


# The parts they share


def _app(result: Result, min_severity: str, limit: int) -> dict[str, Any]:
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
