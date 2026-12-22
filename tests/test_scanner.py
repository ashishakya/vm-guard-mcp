"""The scanner with made-up sources, and proof that it changes nothing."""

import ast
import hashlib
import json
import re
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs

import httpx2
import pytest
from test_projects import COMPOSER_JSON, COMPOSER_LOCK, NPM_V3, PACKAGE_JSON, write

import vm_guard_mcp
from vm_guard_mcp.attention import attention
from vm_guard_mcp.lookups import Lookups
from vm_guard_mcp.projects import Projects
from vm_guard_mcp.scanner import ScanError, Scanner


def osv(id, name, ecosystem, *ranges, severity="HIGH", aliases=(), **extra):
    events = [{"type": "ECOSYSTEM", "events": [{"introduced": a}, *([{"fixed": b}] if b else [])]} for a, b in ranges]
    return {"id": id, "aliases": list(aliases), "summary": f"About {id}", "database_specific": {"severity": severity},
            "affected": [{"package": {"name": name, "ecosystem": ecosystem}, "ranges": events}], **extra}


class Sources:
    """Answers like the real sources. Hosts in `down` give an error."""

    def __init__(self):
        self.down = set()
        self.requests = []
        self.osv = [
            osv("GHSA-aaaa-aaaa-aaaa", "laravel/framework", "Packagist", ("0", "10.5.0"), severity="MODERATE", aliases=["CVE-2025-1"]),
            osv("GHSA-bbbb-bbbb-bbbb", "laravel/framework", "Packagist", ("0", "12.1.0"), severity="CRITICAL"),
            osv("GHSA-cccc-cccc-cccc", "next", "npm", ("14.0.0", "14.2.0"), aliases=["CVE-2025-2"]),
            osv("GHSA-dddd-dddd-dddd", "lodash", "npm", ("0", None)),
            osv("GHSA-eeee-eeee-eeee", "webpack", "npm", ("0", "5.80.0"), withdrawn="2025-01-01T00:00:00Z"),
        ]
        self.packagist = {"symfony/mime": [{
            "advisoryId": "PKSA-1", "packageName": "symfony/mime", "cve": None, "title": "Only on Packagist", "severity": "medium",
            "affectedVersions": ">=6.0.0,<6.4.53", "sources": [{"name": "GitHub", "remoteId": "GHSA-ffff-ffff-ffff"}],
            "link": "https://example.com", "reportedAt": "2026-01-01 00:00:00"}],
            "laravel/framework": [{
            "advisoryId": "PKSA-2", "packageName": "laravel/framework", "cve": "CVE-2025-1", "title": "Same as the first",
            "affectedVersions": "<10.6.0", "sources": [], "severity": "high"}]}
        self.versions = {
            "laravel/framework": ["v13.0.0-beta1", "v12.1.0", "v11.9.0", "v10.6.0", "v10.5.0", "v10.0.0"], "symfony/mime": ["v6.4.53", "v6.2.0"],
            "next": ["14.0.0", "14.2.0", "15.0.0"], "lodash": ["4.17.15", "4.17.21"], "webpack": ["5.75.0"],
        }

    def __call__(self, request):
        self.requests.append(request)
        host, path, body = request.url.host, request.url.path, request.content.decode()
        if host in self.down:
            return httpx2.Response(400)
        reply = httpx2.Response
        if path == "/v1/querybatch":
            return reply(200, json={"results": [
                {"vulns": [{"id": r["id"]} for r in self.osv if r["affected"][0]["package"] == q["package"]]} for q in json.loads(body)["queries"]]})
        if path == "/v1/query":
            return reply(200, json={"vulns": [r for r in self.osv if r["affected"][0]["package"] == json.loads(body)["package"]]})
        if path.startswith("/v1/vulns/"):
            found = [r for r in self.osv if r["id"] == path.rpartition("/")[2]]
            return reply(200, json=found[0]) if found else reply(404)
        if host == "packagist.org":
            found = {n: self.packagist[n] for n in parse_qs(body)["packages[]"] if n in self.packagist}
            return reply(200, json={"advisories": found or []})
        if host == "repo.packagist.org":
            name = path[4:-5]
            entries = [{"version": v, **({"require": {"php": "^8.2"}} if i == 0 else {})} for i, v in enumerate(self.versions[name])]
            return reply(200, json={"packages": {name: entries}})
        if host == "registry.npmjs.org":
            return reply(200, json={"dist-tags": {}, "versions": {v: {"engines": {"node": ">=18"}} for v in self.versions[path[1:]]}})
        if host == "www.cisa.gov":
            return reply(200, json={"vulnerabilities": [{"cveID": "CVE-2025-2"}]})
        if host == "api.first.org":
            return reply(200, json={"data": [{"cve": c, "epss": "0.5"} for c in request.url.params["cve"].split(",")]})
        if host == "endoflife.date":
            return reply(200, json={"result": {"releases": [{"name": "10", "eolFrom": "2025-02-04"}, {"name": "14", "eolFrom": "2999-01-01"}]}})
        raise AssertionError(f"unexpected request to {host}")


@pytest.fixture
def sources():
    return Sources()


@pytest.fixture
def scanner(tmp_path, sources):
    write(tmp_path / "shop", composer_json=COMPOSER_JSON, composer_lock=COMPOSER_LOCK)
    write(tmp_path / "site", package_json=PACKAGE_JSON, package__lock_json=NPM_V3)
    write(tmp_path / "docs")
    return Scanner(Projects(tmp_path), Lookups(httpx2.MockTransport(sources)))


def findings(scanner, project, **options):
    return {f["package"]: f for f in scanner.scan_project(project, **options)["apps"][0]["findings"]}


def test_patch_and_required_upgrade(scanner):
    found = findings(scanner, "shop")
    laravel = found["laravel/framework"]
    # Packagist says 10.5.0 is still affected, so 10.6.0 is the first that fixes that problem.
    assert laravel["patch_version"] == {
        "version": "10.6.0", "result": "leaves 1 of 2 known problems", "still_open": ["GHSA-bbbb-bbbb-bbbb"], "needs": "PHP ^8.2"}
    assert laravel["required_upgrade"]["version"] == "12.1.0" and laravel["severity"] == "critical"
    assert laravel["advisories_total"] == 2  # the same problem from two sources counts once
    mime = found["symfony/mime"]
    assert mime["advisories"][0]["id"] == "GHSA-ffff-ffff-ffff" and mime["patch_version"]["version"] == "6.4.53"
    assert "required_upgrade" not in mime and mime["required_by"] == ["acme/billing", "laravel/framework"]


def test_npm(scanner):
    found = findings(scanner, "site")
    assert list(found) == ["next", "lodash"]  # exploited first; the withdrawn webpack advisory is left out
    assert found["next"]["advisories"][0]["exploited_in_attacks"] is True
    assert found["next"]["advisories"][0]["chance_of_exploitation_30_days"] == 0.5
    assert "No released version fixes this" in found["lodash"]["note"]


@pytest.mark.parametrize("known, score, level", [
    (("low", True, None), 10, "fix now"), (("low", True, None, True), 9.5, "fix now"), (("critical", False, 1.0), 9.4, "fix now"),
    (("critical", False, 0.0), 8, "fix now"), (("critical", False, 0.01, True), 7.2, "fix soon"), (("high", False, 0.25), 7, "fix soon"),
    (("unknown", None, None), 6, "fix soon"), (("high", False, None, True), 5, "plan a fix"), (("low", False, 0.0, True), 1, "low"),
])
def test_attention_score(known, score, level):
    found = attention(*known)
    assert (found.score, found.level) == (score, level)


def test_attention_in_results(scanner, sources):
    report = scanner.scan_project("site")
    first, second = report["apps"][0]["findings"]
    assert first["attention"]["rank"] == 1 and first["attention"]["score"] == 10 and first["attention"]["because_of"] == "GHSA-cccc-cccc-cccc"
    assert "used in attacks" in first["attention"]["why"] and second["attention"]["rank"] == 2 and second["attention"]["score"] < 10
    assert [(row["rank"], row["package"]) for row in report["needs_attention_first"]] == [(1, "next"), (2, "lodash")]
    assert report["needs_attention_first"][0]["move_to"] == "14.2.0"
    assert scanner.suggest_upgrades("site")["apps"][0]["suggestions"][0]["attention"] == first["attention"]
    summary = scanner.scan_all()["apps"][0]
    assert summary["highest_score"] == 10 and "score 10.0, fix now" in summary["most_urgent"][0]
    assert scanner.get_advisory("GHSA-cccc-cccc-cccc")["attention"]["score"] == 10


def test_a_package_in_several_apps_gets_one_row(scanner, tmp_path):
    write(tmp_path / "site" / "admin", package_json=PACKAGE_JSON, package__lock_json=NPM_V3)
    report = scanner.scan_project("site")
    assert len(report["apps"]) == 2
    assert [(row["package"], row["apps"]) for row in report["needs_attention_first"]] == [
        ("next", ["site", "site/admin"]), ("lodash", ["site", "site/admin"])]


def test_unknown_attacks_are_not_shown_as_no_attacks(scanner, sources):
    sources.down = {"www.cisa.gov", "api.first.org"}
    why = findings(scanner, "site")["next"]["attention"]["why"]
    assert "not known whether it is used in attacks" in why and "chance of attack in 30 days is unknown" in why


def test_suggestions_are_text_with_a_warning(scanner):
    result = scanner.suggest_upgrades("shop")
    assert "nothing was changed or run" in result["important"]
    laravel, mime = result["apps"][0]["suggestions"]
    assert laravel["required_upgrade"]["command"] == "composer require laravel/framework:^12.1.0 --with-all-dependencies"
    assert mime["patch_version"]["command"] == "composer update symfony/mime --with-all-dependencies" and "required_by" in mime["patch_version"]["how"]
    assert scanner.suggest_upgrades("site")["apps"][0]["suggestions"][0]["patch_version"]["command"] == "npm install next@14.2.0"


def test_scan_all_and_support(scanner):
    result = scanner.scan_all()
    assert [app["project"] for app in result["apps"]] == ["site", "shop"]
    assert result["apps"][0]["support"][0]["supported"] is True
    assert result["apps"][1]["support"] == [
        {"framework": "Laravel", "installed": "v10.0.0", "security_fixes": "ended on 2025-02-04", "supported": False}]
    assert scanner.list_projects()["projects"][0]["note"] == "No composer.json or package.json was found."


def test_filters(scanner):
    assert "more_not_shown" in scanner.scan_project("shop", limit=1)["apps"][0]
    report = scanner.scan_project("shop", "critical")["apps"][0]
    assert len(report["findings"]) == 1 and report["below_min_severity"] == 1
    assert "webpack" not in str(scanner.scan_project("site", include_dev=False))


@pytest.mark.parametrize("host, project, says", [
    ("api.osv.dev", "site", "NOT CHECKED: OSV.dev did not answer"), ("packagist.org", "shop", "NOT FULLY CHECKED: Packagist"),
    ("registry.npmjs.org", "site", "No version could be suggested"), ("www.cisa.gov", "site", "Not known whether"),
    ("api.first.org", "site", "chance of exploitation is missing"),
])
def test_a_source_that_is_down_is_never_silent(scanner, sources, host, project, says):
    sources.down = {host}
    result = scanner.scan_project(project)
    assert says in str(result["warnings"])
    if "CHECKED" in says:
        assert "not everything" in result["apps"][0]["status"] and result["apps"][0]["not_checked"]
    sources.down = set()
    assert "warnings" not in scanner.scan_project(project)  # failures are not remembered


def test_everything_down(scanner, sources, monkeypatch):
    sources.down = {"api.osv.dev", "packagist.org", "endoflife.date"}
    for project in ("shop", "site"):
        app = scanner.scan_project(project)["apps"][0]
        assert app["status"].endswith("not everything could be checked exactly") and app["packages_checked"] == 0
    assert "unknown" in str(scanner.scan_all()["apps"][0]["support"])


def test_slow_sources_are_tried_again(sources, monkeypatch):
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    replies = [httpx2.Response(503), httpx2.Response(429), httpx2.Response(200, json={"vulnerabilities": [{"cveID": "CVE-1"}]})]
    assert Lookups(httpx2.MockTransport(lambda request: replies.pop(0))).exploited() == {"CVE-1"}


def test_advisory(scanner):
    found = scanner.get_advisory("ghsa-CCCC-cccc-cccc")
    assert found["packages"] == [{"ecosystem": "npm", "name": "next", "fixed_in": ["14.2.0"]}] and found["exploited_in_attacks"] is True
    with pytest.raises(ScanError, match="scan that project again"):
        scanner.get_advisory("GHSA-ffff-ffff-ffff")
    scanner.scan_project("shop")
    assert scanner.get_advisory("GHSA-ffff-ffff-ffff")["packages"][0]["affected_versions"] == ">=6.0.0,<6.4.53"
    for wrong in ("../../etc", "x", "GHSA-a/b", ""):
        with pytest.raises(ScanError, match="Give an advisory id"):
            scanner.get_advisory(wrong)


def test_only_public_names_are_sent(scanner, sources):
    scanner.scan_all()
    sent = " ".join(f"{r.url} {r.content.decode()} {dict(r.headers)}" for r in sources.requests)
    assert "laravel" in sent
    for private in ("acme", "shop", str(scanner.projects.root), "vm-guard", "vm_guard"):
        assert private not in sent
    assert {r.url.scheme for r in sources.requests} == {"https"}


# Nothing is changed or run

_watched: list[tuple[str, str]] | None = None


def _watch(event, arguments):
    if _watched is None:
        return
    if event == "open":
        path, mode, flags = arguments
        if (isinstance(mode, str) and set(mode) & set("wax+")) or (isinstance(flags, int) and flags & 0o3103):  # write, create, truncate, append
            _watched.append((event, str(path)))
    elif re.match(r"subprocess|os\.(system|exec|posix_spawn|spawn|fork|remove|rename|mkdir|rmdir|chmod|chown|link|symlink|truncate|utime)|pty|shutil", event):
        _watched.append((event, str(arguments)))


def test_a_scan_changes_and_runs_nothing(scanner, tmp_path):
    def state():
        return {str(p): (p.stat().st_mtime_ns, p.stat().st_mode, hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else "")
                for p in [tmp_path, *tmp_path.rglob("*")]}

    global _watched
    before = state()
    sys.addaudithook(_watch)
    _watched = []
    try:
        scanner.list_projects()
        scanner.scan_all()
        scanner.scan_project("shop")
        scanner.suggest_upgrades("site")
        scanner.get_advisory("GHSA-cccc-cccc-cccc")
        seen = list(_watched)
        # The watch itself works:
        open(tmp_path / "probe", "w").close()
        assert len(_watched) == len(seen) + 1
    finally:
        _watched = None
    (tmp_path / "probe").unlink()
    assert seen == []
    after = state()
    before.pop(str(tmp_path)), after.pop(str(tmp_path))  # the probe touched this folder's time
    assert after == before


def test_the_code_cannot_start_programs():
    for file in Path(vm_guard_mcp.__file__).parent.glob("*.py"):
        for node in ast.walk(ast.parse(file.read_text())):
            if isinstance(node, ast.Import | ast.ImportFrom):
                names = {alias.name.partition(".")[0] for alias in node.names} | {(getattr(node, "module", "") or "").partition(".")[0]}
                assert not names & {"subprocess", "pty", "shutil", "ctypes", "multiprocessing", "importlib"}, file.name
            elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "os":
                assert node.attr in {"environ", "open", "close", "fstat", "scandir"} or node.attr.startswith("O_"), f"{file.name}: os.{node.attr}"
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in {"eval", "exec", "__import__", "compile"}, file.name
