"""Reads what is installed from the files of Composer, npm, Yarn and pnpm. Nothing is run or written."""

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

import yaml

from .versions import COMPOSER, NPM, lowest_allowed, parse

_YamlLoader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)

# Names end up in web addresses and in suggested commands, so anything unusual is refused.
_NAMES = {
    COMPOSER: re.compile(r"[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*"),
    NPM: re.compile(r"(@[a-z0-9~_][a-z0-9._~-]*/)?[A-Za-z0-9_][A-Za-z0-9._~-]*"),
}
_PUBLIC_NPM = ("https://registry.npmjs.org/", "https://registry.yarnpkg.com/")

PRIVATE = "not from the public registry, so its name was not sent out"
UNRELEASED = "not a released version"
MISSING = "listed as a dependency but missing from the lockfile, which may be out of date"


class LockError(Exception):
    """A dependency file could not be understood."""


@dataclass(frozen=True)
class Package:
    ecosystem: str
    name: str
    version: str
    direct: bool = False
    dev: bool = False
    via: tuple[str, ...] = ()  # for an indirect package, the direct ones that pull it in
    alias: str | None = None  # the name package.json gives it, if that differs


@dataclass
class Dependencies:
    manager: str  # composer, npm, yarn, yarn-berry or pnpm
    source: str  # the file that the versions came from
    estimated: bool = False
    packages: list[Package] = field(default_factory=list)
    unchecked: dict[str, str] = field(default_factory=dict)  # package: reason


@dataclass
class Node:
    """One installed copy of a package."""

    name: str
    version: str
    public: bool
    needs: set[str] = field(default_factory=set)


class Registries:
    """Which npm packages come from the public registry, by .npmrc and .yarnrc.yml. Tokens are never kept."""

    def __init__(self, npmrc: str = "", yarnrc: str = "") -> None:
        self.default = True
        self.scopes: dict[str, bool] = {}
        for text in npmrc.splitlines():
            if match := re.fullmatch(r"\s*(?:(@[^:\s]+):)?registry\s*=\s*[\"']?([^\s\"']+)[\"']?\s*", text):
                self._set(match[1], match[2])
        if yarnrc:
            settings = _mapping(_yaml(yarnrc, ".yarnrc.yml"))
            if server := settings.get("npmRegistryServer"):
                self._set(None, str(server))
            for scope, values in _mapping(settings.get("npmScopes")).items():
                if server := _mapping(values).get("npmRegistryServer"):
                    self._set(f"@{scope}", str(server))

    def _set(self, scope: str | None, url: str) -> None:
        public = (url.rstrip("/") + "/").startswith(_PUBLIC_NPM)
        if scope:
            self.scopes[scope] = public
        else:
            self.default = public

    def public(self, name: str, resolved: Any = None) -> bool:
        if resolved:
            return str(resolved).startswith(_PUBLIC_NPM)
        return self.scopes.get(name.partition("/")[0], self.default)


def load_json(text: str, name: str) -> dict[str, Any]:
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as error:
        raise LockError(f"{name} is not valid JSON") from error
    if not isinstance(data, dict):
        raise LockError(f"{name} has an unexpected format")
    return data


# Composer


def composer_direct(manifest: Mapping[str, Any]) -> tuple[dict[str, str], dict[str, str]]:
    """Direct dependencies and development ones. PHP itself and its extensions have no slash in their name."""
    return tuple(  # type: ignore[return-value]
        {name.lower(): str(spec) for name, spec in _mapping(manifest.get(key)).items() if "/" in name}
        for key in ("require", "require-dev")
    )


def composer_lock(manifest: Mapping[str, Any], text: str) -> Dependencies:
    lock = load_json(text, "composer.lock")
    entries = [_mapping(e) for key in ("packages", "packages-dev") for e in _list(lock.get(key))]
    provider = {}
    for entry in entries:
        for name in _mapping(entry.get("replace")):
            provider[name.lower()] = str(entry.get("name", "")).lower()
    nodes = {}
    for entry in entries:
        name = str(entry.get("name", "")).lower()
        nodes[name] = Node(
            name,
            str(entry.get("version", "")),
            str(entry.get("notification-url", "")).startswith("https://packagist.org/"),
            {provider.get(need.lower(), need.lower()) for need in _mapping(entry.get("require"))},
        )
    main, dev = ({name: name for name in wanted} for wanted in composer_direct(manifest))
    found = _collect(COMPOSER, "composer", "composer.lock", nodes, main, dev)
    found.unchecked.update({name: MISSING for name in {**main, **dev} if name not in nodes and name not in provider})
    return found


def composer_estimate(manifest: Mapping[str, Any]) -> Dependencies:
    main, dev = composer_direct(manifest)
    # Without a lockfile, nothing says which packages come from a private repository.
    repositories = manifest.get("repositories")
    values = repositories.values() if isinstance(repositories, dict) else _list(repositories)
    private = any(value for value in values if value is not False and _mapping(value).get("packagist.org") is not False)
    return _estimate(COMPOSER, "composer", "composer.json", main, dev, lambda name: not private)


# npm


def npm_direct(manifest: Mapping[str, Any]) -> tuple[dict[str, str], dict[str, str]]:
    main = {**_mapping(manifest.get("optionalDependencies")), **_mapping(manifest.get("dependencies"))}
    dev = {name: spec for name, spec in _mapping(manifest.get("devDependencies")).items() if name not in main}
    return {k: str(v) for k, v in main.items()}, {k: str(v) for k, v in dev.items()}


def npm_lock(manifest: Mapping[str, Any], text: str, registries: Registries, name: str = "package-lock.json") -> Dependencies:
    lock = load_json(text, name)
    if isinstance(lock.get("packages"), dict):
        entries = {path: _mapping(entry) for path, entry in lock["packages"].items()}
    else:
        entries = {}
        _flatten_v1(_mapping(lock.get("dependencies")), "", entries)
    entries[""] = {**entries.get("", {}), **{k: v for k, v in manifest.items() if k.endswith("ependencies")}}

    def find(start: str, package: str) -> str | None:
        """Looks where Node.js would: in this folder's node_modules, then in each one above."""
        base = start
        while True:
            path = f"{base}/node_modules/{package}" if base else f"node_modules/{package}"
            if path in entries:
                return str(entries[path].get("resolved")) if entries[path].get("link") else path
            if not base:
                return None
            index = base.rfind("node_modules/")
            base = base[:index].rstrip("/") if index >= 0 else ""

    nodes, main, dev = {}, {}, {}
    for path, entry in entries.items():
        if entry.get("link"):
            continue
        needs, dev_needs = npm_direct(entry)
        if "node_modules/" not in path:  # the project itself, or one of its workspaces
            main.update({found: n for n in needs if (found := find(path, n))})
            dev.update({found: n for n in dev_needs if (found := find(path, n))})
            continue
        installed = str(entry.get("name") or path.rpartition("node_modules/")[2])
        needs.update(_mapping(entry.get("peerDependencies")))
        nodes[path] = Node(
            installed,
            str(entry.get("version", "")),
            registries.public(installed, entry.get("resolved")),
            {found for need in needs if (found := find(path, need))},
        )
    return _collect(NPM, "npm", name, nodes, main, dev)


def _flatten_v1(dependencies: Mapping[str, Any], parent: str, entries: dict[str, Any]) -> None:
    for name, value in dependencies.items():
        entry = _mapping(value)
        path = f"{parent}/node_modules/{name}" if parent else f"node_modules/{name}"
        version = str(entry.get("version", ""))
        flat = {"version": version, "resolved": entry.get("resolved"), "dependencies": _mapping(entry.get("requires"))}
        if version.startswith("npm:"):
            flat["name"], _, flat["version"] = version[4:].rpartition("@")
        entries[path] = flat
        _flatten_v1(_mapping(entry.get("dependencies")), path, entries)


def npm_missing(found: Dependencies, manifests: Iterable[Mapping[str, Any]]) -> dict[str, str]:
    """Direct dependencies that a lockfile should hold but doesn't. The project's own workspaces and folders are left out."""
    manifests = list(manifests)
    own = {str(manifest.get("name")) for manifest in manifests}
    present = {package.alias or package.name for package in found.packages if package.direct} | found.unchecked.keys() | own
    wanted = {name: spec for manifest in manifests for part in npm_direct(manifest) for name, spec in part.items()}
    local = ("workspace:", "file:", "link:", "portal:")
    return {name: MISSING for name, spec in wanted.items() if name not in present and not spec.startswith(local)}


def npm_estimate(manifest: Mapping[str, Any], registries: Registries, manager: str = "npm") -> Dependencies:
    main, dev = npm_direct(manifest)
    return _estimate(NPM, manager, "package.json", main, dev, registries.public)


# Yarn


def yarn_lock(manifests: Iterable[Mapping[str, Any]], text: str, registries: Registries) -> Dependencies:
    berry = re.search(r"^__metadata:", text, re.MULTILINE) is not None
    entries = _mapping(_yaml(text, "yarn.lock")) if berry else _yarn_classic(text)
    by_pattern: dict[str, str] = {}
    nodes: dict[str, Node] = {}
    for key, value in entries.items():
        entry = _mapping(value)
        resolution = str(entry.get("resolution", ""))
        if key == "__metadata" or "@workspace:" in resolution:
            continue
        patterns = [pattern.strip().strip('"') for pattern in str(key).split(",")]
        by_pattern.update(dict.fromkeys(patterns, key))
        name, _, wanted = _split(resolution or patterns[0])
        if not berry and wanted.startswith("npm:"):  # an alias, such as old@npm:real@^1
            name = _split(wanted[4:])[0]
        public = registries.public(name, entry.get("resolved")) and (not berry or wanted.startswith("npm:"))
        nodes[key] = Node(name, str(entry.get("version", "")), public)

    def find(name: str, spec: Any) -> str | None:
        return by_pattern.get(f"{name}@{spec}") or by_pattern.get(f"{name}@npm:{spec}")

    for key, node in nodes.items():
        needs = {**_mapping(entries[key].get("optionalDependencies")), **_mapping(entries[key].get("dependencies"))}
        node.needs = {found for name, spec in needs.items() if (found := find(name, spec))}
    main, dev = {}, {}
    for manifest in manifests:
        for target, wanted_ones in zip((main, dev), npm_direct(manifest), strict=True):
            target.update({found: name for name, spec in wanted_ones.items() if (found := find(name, spec))})
    return _collect(NPM, "yarn-berry" if berry else "yarn", "yarn.lock", nodes, main, dev)


def _yarn_classic(text: str) -> dict[str, Any]:
    if "yarn lockfile v1" not in text[:500]:
        raise LockError("yarn.lock has an unexpected format")
    entries: dict[str, Any] = {}
    entry: dict[str, Any] = {}
    section: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        content = line.strip()
        if indent == 0:
            entry = entries[content.rstrip(":").replace('"', "")] = {}
        elif content.endswith(":"):
            section = entry[content[:-1]] = {}
        else:
            name, _, value = content.partition(" ") if content[0] != '"' else content[1:].partition('" ')
            (entry if indent == 2 else section)[name] = value.strip().strip('"')
    return entries


# pnpm


def pnpm_lock(text: str, registries: Registries) -> Dependencies:
    lock = _mapping(_yaml(text, "pnpm-lock.yaml"))
    if "lockfileVersion" not in lock:
        raise LockError("pnpm-lock.yaml has an unexpected format")
    packages = _mapping(lock.get("packages"))
    snapshots = _mapping(lock.get("snapshots")) or packages  # separate since version 9
    slash = str(lock["lockfileVersion"]).startswith("5")

    def find(name: str, value: Any) -> str | None:
        version = str(_mapping(value).get("version") if isinstance(value, dict) else value)
        options = (f"/{name}/{version}", f"/{name}@{version}", f"{name}@{version}", version, f"/{version}")
        return next((option for option in options if option in snapshots), None)

    nodes = {}
    for key, value in snapshots.items():
        entry = _mapping(value)
        plain = str(key).partition("(")[0]
        details = _mapping(packages.get(plain)) or entry
        if slash:
            name, _, version = plain.lstrip("/").rpartition("/")
            version = version.partition("_")[0]
        else:
            name, _, version = _split(plain.lstrip("/"))
        name, version = str(details.get("name") or name), str(details.get("version") or version)
        needs = {**_mapping(entry.get("optionalDependencies")), **_mapping(entry.get("dependencies"))}
        nodes[key] = Node(
            name,
            version,
            registries.public(name, _mapping(details.get("resolution")).get("tarball")),
            {found for need, spec in needs.items() if (found := find(need, spec))},
        )
    main, dev = {}, {}
    for importer in _mapping(lock.get("importers")).values() or [lock]:
        importer = _mapping(importer)
        for target, keys in ((main, ("dependencies", "optionalDependencies")), (dev, ("devDependencies",))):
            for key in keys:
                direct = _mapping(importer.get(key))
                target.update({found: name for name, value in direct.items() if (found := find(name, value))})
    return _collect(NPM, "pnpm", "pnpm-lock.yaml", nodes, main, dev)


# Shared


def _collect(
    ecosystem: str, manager: str, source: str, nodes: Mapping[str, Node], direct_main: Mapping[str, str], direct_dev: Mapping[str, str]
) -> Dependencies:
    """Turns installed copies into packages, and finds which direct dependency pulls each one in.

    The direct dependencies are given by node, with the name that the manifest uses.
    """
    main, dev = set(direct_main) & nodes.keys(), set(direct_dev) & nodes.keys()
    wanted_as = {**direct_dev, **direct_main}
    via: dict[str, set[str]] = {key: set() for key in nodes}
    used_by_main: set[str] = set()
    for start in main | dev:
        reached, waiting = {start}, [start]
        while waiting:
            for need in nodes[waiting.pop()].needs:
                if need in nodes and need not in reached:
                    reached.add(need)
                    waiting.append(need)
        for key in reached - {start}:
            via[key].add(nodes[start].name)
        if start in main:
            used_by_main |= reached
    result = Dependencies(manager, source)
    merged: dict[tuple[str, str], Package] = {}
    for key, node in nodes.items():
        reason = _reason(ecosystem, node.name, node.version, node.public)
        if reason:
            result.unchecked[node.name or key] = reason
            continue
        direct = key in main or key in dev
        # A package that nothing seems to need is counted as used, to be on the safe side.
        only_dev = key not in used_by_main and (key in dev or bool(via[key]))
        before = merged.get((node.name, node.version))
        parents = via[key] | set(before.via if before else ())
        alias = wanted_as.get(key) if direct else None
        alias = alias if alias and alias != node.name and _NAMES[ecosystem].fullmatch(alias) else before.alias if before else None
        direct = direct or bool(before and before.direct)
        merged[node.name, node.version] = Package(
            ecosystem,
            node.name,
            node.version,
            direct,
            only_dev and (before is None or before.dev),
            () if direct else tuple(sorted(parents)),
            alias,
        )
    result.packages = sorted(merged.values(), key=lambda package: (package.name, package.version))
    return result


def _estimate(
    ecosystem: str, manager: str, source: str, main: Mapping[str, str], dev: Mapping[str, str], public: Any
) -> Dependencies:
    result = Dependencies(manager, source, estimated=True)
    for wanted, only_dev in ((main, False), (dev, True)):
        for name, constraint in wanted.items():
            version = lowest_allowed(ecosystem, constraint) or ""
            if reason := _reason(ecosystem, name, version, public(name)):
                result.unchecked[name] = "no lockfile, and the version can't be told" if reason == UNRELEASED else reason
            else:
                result.packages.append(Package(ecosystem, name, version, True, only_dev))
    return result


def _reason(ecosystem: str, name: str, version: str, public: bool) -> str | None:
    if not _NAMES[ecosystem].fullmatch(name):
        return "unusual package name"
    if not public:
        return PRIVATE
    return None if parse(ecosystem, version) else UNRELEASED


def _split(pattern: str) -> tuple[str, str, str]:
    """Splits name@version, where the name can start with @ too."""
    index = pattern.find("@", 1)
    return (pattern, "", "") if index < 0 else (pattern[:index], "@", pattern[index + 1 :])


def _yaml(text: str, name: str) -> Any:
    try:
        documents = [document for document in yaml.load_all(text, Loader=_YamlLoader) if document]
    except (yaml.YAMLError, RecursionError, ValueError) as error:
        raise LockError(f"{name} is not valid YAML") from error
    return documents[-1] if documents else {}


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []
