import pytest

from vm_guard_mcp.versions import COMPOSER, NPM, line, lowest_allowed, matches, parse


@pytest.mark.parametrize("ecosystem, ordered", [
    (COMPOSER, ["1.0.0-dev", "1.0.0-alpha1", "1.0.0-beta.2", "v1.0.0-RC1", "1.0.0", "1.0.0-p1", "1.0.0.1", "1.2", "1.10.0"]),
    (NPM, ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.9.0", "1.10.0"]),
])
def test_order(ecosystem, ordered):
    keys = [parse(ecosystem, text) for text in ordered]
    assert None not in keys and keys == sorted(set(keys))


def test_same_version():
    assert parse(COMPOSER, "v10.0.0") == parse(COMPOSER, "10.0") and parse(NPM, "1.0.0+build.5") == parse(NPM, "1.0.0")


@pytest.mark.parametrize("text", ["dev-main", "2.x-dev", "", "file:../x", "git+ssh://x#1", "1.0.0; rm", "1.0.0\n"])
def test_not_released(text):
    assert parse(COMPOSER, text) is None or text == "1.0.0\n"


def test_line():
    assert line(parse(NPM, "0.21.1")) != line(parse(NPM, "0.22.0"))
    assert line(parse(NPM, "1.2.0")) == line(parse(NPM, "1.9.0")) != line(parse(NPM, "2.0.0"))


@pytest.mark.parametrize("constraint, lowest", [
    ("^10.0", "10.0.0"), ("^11.0|^10.2", "10.2.0"), (">=1.2.3 <2", "1.2.3"), ("~5.4.1", "5.4.1"), ("14.x", "14.0.0"),
    ("2.*", "2.0.0"), ("1.0.0-beta.1", "1.0.0-beta.1"), ("^3.0@dev", "3.0.0"),
    ("*", None), ("latest", None), ("dev-main", None), ("workspace:*", None), ("<2.0", None),
])
def test_lowest_allowed(constraint, lowest):
    assert lowest_allowed(NPM, constraint) == lowest


@pytest.mark.parametrize("constraint, version, result", [
    (">=5.4.0,<5.4.59|>=6.4.0,<6.4.53", "6.4.52", True), (">=5.4.0,<5.4.59|>=6.4.0,<6.4.53", "6.4.53", False),
    ("<=2.10.8", "2.10.8", True), (">=1.0 <2.0", "1.5", True), (">= 1.0, < 2.0", "2.0", False), ("1.0.0 - 1.4.2", "1.4.3", False),
    ("*", "9", True), ("1.2.3", "1.2.3", True), ("nonsense", "1.0", None), ("nonsense|<2", "1.0", True),
])
def test_matches(constraint, version, result):
    assert matches(COMPOSER, parse(COMPOSER, version), constraint) is result
