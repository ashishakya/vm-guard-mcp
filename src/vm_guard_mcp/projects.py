"""Finds the projects in one folder and the dependency files in each. Files are only ever read."""

import os
import stat
from collections.abc import Iterator
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path
from typing import Any

from .lockfiles import (
    Dependencies,
    LockError,
    Registries,
    composer_estimate,
    composer_lock,
    load_json,
    npm_estimate,
    npm_lock,
    npm_missing,
    pnpm_lock,
    yarn_lock,
)

MAX_DEPTH = 4  # folders below the project's own
MAX_BYTES = 50_000_000
SKIPPED = {"vendor", "node_modules", "bower_components", "storage", "dist", "build", "out", "coverage"}
NPM_LOCKS = ("pnpm-lock.yaml", "yarn.lock", "package-lock.json", "npm-shrinkwrap.json")
OTHER_LOCKS = ("bun.lock", "bun.lockb")


class ProjectError(Exception):
    """The projects folder or a project can't be used."""


@dataclass
class App:
    """A folder with a composer.json, a package.json or both."""

    project: str
    path: str  # relative to the projects folder
    dependencies: list[Dependencies] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)


class Projects:
    """Every folder in `root` is a project with that name. New ones are found without a restart."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def names(self) -> list[str]:
        try:
            return sorted(p.name for p in self.root.iterdir() if not p.name.startswith(".") and p.is_dir())
        except OSError as error:
            raise ProjectError(f"Cannot list the projects in {self.root}: {error.strerror}") from error

    def load(self, name: str | None = None) -> tuple[list[App], list[str]]:
        """The apps of one project or of all, and the folders that could not be read."""
        names = self.names()
        if name is not None and name not in names:
            raise ProjectError(f"There is no project {name!r}. Projects: {', '.join(names) or 'none'}")
        apps: list[App] = []
        problems: list[str] = []
        for project in [name] if name is not None else names:
            apps += self._apps(project, problems)
        return apps, problems

    def _apps(self, project: str, problems: list[str]) -> list[App]:
        folder = self.root / project
        if not self._inside(folder):
            problems.append(f"{project}: links to a place outside the projects folder, so it was skipped")
            return []
        found = list(self._folders(folder, problems))
        manifests = {f: self._manifest(f / "package.json", names, problems) for f, names in found if "package.json" in names}
        # Members of a workspace are covered by the lockfile of the folder above that lists them.
        members: dict[Path, list[Path]] = {}
        for member in manifests:
            for owner in member.parents:
                if owner in manifests and self._lists(owner, manifests[owner], member):
                    members.setdefault(owner, []).append(member)
                    break
        covered = {member for group in members.values() for member in group}
        apps = []
        for path, names in found:
            app = App(project, str(path.relative_to(self.root)))
            if "composer.json" in names:
                self._read(app, lambda: self._composer(path, names))
            if "package.json" in names and path not in covered:
                others = [manifests[member] for member in members.get(path, [])]
                self._read(app, lambda: self._npm(app, path, names, others))
            if app.dependencies or app.problems:
                apps.append(app)
        return apps

    def _folders(self, top: Path, problems: list[str]) -> Iterator[tuple[Path, set[str]]]:
        waiting = [(top, 0)]
        while waiting:
            folder, depth = waiting.pop()
            try:
                entries = sorted(os.scandir(folder), key=lambda entry: entry.name)
            except OSError as error:
                problems.append(f"{folder.relative_to(self.root)}: cannot be read ({error.strerror})")
                continue
            names = {entry.name for entry in entries}
            if names & {"composer.json", "package.json"}:
                yield folder, names
            # Deployment tools keep old releases next to a link to the current one: only that one counts.
            if "releases" in names and (folder / "current").is_symlink():
                current = folder / "current"
                if self._inside(current) and current.is_dir():
                    waiting.append((current, depth + 1))
                else:
                    problems.append(f"{current.relative_to(self.root)}: does not lead to a release in the projects folder")
                skipped = SKIPPED | {"releases"}
            else:
                skipped = SKIPPED
            if depth < MAX_DEPTH:
                waiting += [
                    (folder / entry.name, depth + 1)
                    for entry in reversed(entries)
                    if entry.is_dir(follow_symlinks=False) and entry.name not in skipped and not entry.name.startswith(".")
                ]

    def _inside(self, path: Path) -> bool:
        try:
            return path.resolve(strict=True).is_relative_to(self.root.resolve())
        except (OSError, RuntimeError):
            return False

    def _text(self, path: Path) -> str:
        if not self._inside(path):
            raise LockError(f"{path.name} can't be opened, or is a link to a place outside the projects folder")
        try:
            # Not blocking, so that a named pipe can't make the server wait for ever.
            with open(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC), "rb") as file:
                status = os.fstat(file.fileno())
                if not stat.S_ISREG(status.st_mode) or status.st_size > MAX_BYTES:
                    raise LockError(f"{path.name} is not a normal file or is too large")
                return file.read(MAX_BYTES).decode("utf-8-sig")
        except OSError as error:
            raise LockError(f"{path.name} cannot be read ({error.strerror})") from error
        except UnicodeDecodeError as error:
            raise LockError(f"{path.name} is not a text file") from error

    def _manifest(self, path: Path, names: set[str], problems: list[str]) -> dict[str, Any]:
        try:
            return load_json(self._text(path), path.name)
        except LockError:
            return {}  # reported when the app itself is read

    def _lists(self, owner: Path, manifest: dict[str, Any], member: Path) -> bool:
        workspaces = manifest.get("workspaces")
        patterns = workspaces.get("packages") if isinstance(workspaces, dict) else workspaces
        if (owner / "pnpm-workspace.yaml").exists():
            try:
                lines = self._text(owner / "pnpm-workspace.yaml").splitlines()
            except LockError:
                lines = []
            patterns = [line.strip()[2:].strip(" '\"") for line in lines if line.strip().startswith("- ")]
        relative = member.relative_to(owner).as_posix()
        return isinstance(patterns, list) and any(fnmatch(relative, str(p).removeprefix("./").rstrip("/")) for p in patterns)

    def _read(self, app: App, read: Any) -> None:
        try:
            app.dependencies.append(read())
        except LockError as error:
            app.problems.append(f"NOT CHECKED: {error}")
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError) as error:
            app.problems.append(f"NOT CHECKED: a dependency file has an unexpected format ({type(error).__name__})")

    def _composer(self, path: Path, names: set[str]) -> Dependencies:
        manifest = load_json(self._text(path / "composer.json"), "composer.json")
        if "composer.lock" in names:
            return composer_lock(manifest, self._text(path / "composer.lock"))
        return composer_estimate(manifest)

    def _npm(self, app: App, path: Path, names: set[str], members: list[dict[str, Any]]) -> Dependencies:
        manifest = load_json(self._text(path / "package.json"), "package.json")
        registries = Registries(*(self._text(path / f) if f in names else "" for f in (".npmrc", ".yarnrc.yml")))
        locks = [name for name in NPM_LOCKS if name in names]
        if not locks:
            if other := [name for name in OTHER_LOCKS if name in names]:
                app.problems.append(f"{other[0]} is not supported, so versions are estimated from package.json")
            return npm_estimate(manifest, registries)
        locks.sort(key=lambda name: (path / name).stat().st_mtime, reverse=True)
        if len(locks) > 1:
            app.problems.append(f"There are several lockfiles. {locks[0]} is the newest, so it was used; not {', '.join(locks[1:])}")
        text = self._text(path / locks[0])
        if locks[0] == "pnpm-lock.yaml":
            found = pnpm_lock(text, registries)
        elif locks[0] == "yarn.lock":
            found = yarn_lock([manifest, *members], text, registries)
        else:
            found = npm_lock(manifest, text, registries, locks[0])
        found.unchecked.update(npm_missing(found, [manifest, *members]))
        return found
