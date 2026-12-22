import json
import os

import pytest

from vm_guard_mcp.lockfiles import MISSING, PRIVATE
from vm_guard_mcp.projects import ProjectError, Projects

COMPOSER_LOCK = {
    "packages": [
        {"name": "laravel/framework", "version": "v10.0.0", "require": {"php": "^8.1", "symfony/mime": "^6.2"},
         "replace": {"illuminate/support": "self.version"}, "notification-url": "https://packagist.org/downloads/"},
        {"name": "symfony/mime", "version": "v6.2.0", "notification-url": "https://packagist.org/downloads/"},
        {"name": "acme/billing", "version": "1.0.0", "require": {"illuminate/support": "^10"}},
        {"name": "acme2/fork", "version": "dev-main", "notification-url": "https://packagist.org/downloads/"},
    ],
    "packages-dev": [{"name": "phpunit/phpunit", "version": "10.1.0", "notification-url": "https://packagist.org/downloads/"}],
}
COMPOSER_JSON = {"require": {"php": "^8.1", "laravel/framework": "^10.0", "acme/billing": "*"}, "require-dev": {"phpunit/phpunit": "^10"}}
PACKAGE_JSON = {"dependencies": {"next": "14.0.0", "old": "npm:lodash@4.17.15"}, "devDependencies": {"webpack": "^5.0.0"}}
R = "https://registry.npmjs.org/"

NPM_V3 = {"lockfileVersion": 3, "packages": {
    "": PACKAGE_JSON,
    "node_modules/next": {"version": "14.0.0", "resolved": R + "next", "dependencies": {"postcss": "8.4.31"}},
    "node_modules/next/node_modules/postcss": {"version": "8.4.31", "resolved": R + "p", "dependencies": {"nanoid": "^3"}},
    "node_modules/nanoid": {"version": "3.3.6", "resolved": R + "n"},
    "node_modules/old": {"name": "lodash", "version": "4.17.15", "resolved": R + "l"},
    "node_modules/webpack": {"version": "5.75.0", "resolved": R + "w", "dev": True, "dependencies": {"postcss": "^8"}},
    "node_modules/postcss": {"version": "8.5.0", "resolved": R + "p5", "dev": True},
}}
NPM_V1 = {"lockfileVersion": 1, "dependencies": {
    "next": {"version": "14.0.0", "resolved": R + "next", "requires": {"postcss": "8.4.31"},
             "dependencies": {"postcss": {"version": "8.4.31", "resolved": R + "p", "requires": {"nanoid": "^3"}}}},
    "nanoid": {"version": "3.3.6", "resolved": R + "n"},
    "old": {"version": "npm:lodash@4.17.15", "resolved": R + "l"},
    "webpack": {"version": "5.75.0", "resolved": R + "w", "dev": True, "requires": {"postcss": "^8"}},
    "postcss": {"version": "8.5.0", "resolved": R + "p5", "dev": True},
}}
YARN_1 = f'''# yarn lockfile v1


nanoid@^3, nanoid@^3.3.6:
  version "3.3.6"
  resolved "{R}n"

next@14.0.0:
  version "14.0.0"
  resolved "{R}next"
  dependencies:
    postcss "8.4.31"

"old@npm:lodash@4.17.15":
  version "4.17.15"
  resolved "{R}l"

postcss@8.4.31:
  version "8.4.31"
  resolved "{R}p"
  dependencies:
    nanoid "^3"

postcss@^8:
  version "8.5.0"
  resolved "{R}p5"

webpack@^5.0.0:
  version "5.75.0"
  resolved "{R}w"
  dependencies:
    postcss "^8"
'''
BERRY = '''__metadata:
  version: 8

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    next: "npm:14.0.0"

"nanoid@npm:^3, nanoid@npm:^3.3.6":
  version: 3.3.6
  resolution: "nanoid@npm:3.3.6"

"next@npm:14.0.0":
  version: 14.0.0
  resolution: "next@npm:14.0.0"
  dependencies:
    postcss: "npm:8.4.31"

"old@npm:lodash@4.17.15":
  version: 4.17.15
  resolution: "lodash@npm:4.17.15"

"postcss@npm:8.4.31":
  version: 8.4.31
  resolution: "postcss@npm:8.4.31"
  dependencies:
    nanoid: "npm:^3"

"postcss@npm:^8":
  version: 8.5.0
  resolution: "postcss@npm:8.5.0"

"webpack@npm:^5.0.0":
  version: 5.75.0
  resolution: "webpack@npm:5.75.0"
  dependencies:
    postcss: "npm:^8"
'''
PNPM_9 = '''lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      next:
        specifier: 14.0.0
        version: 14.0.0(react@18.2.0)
      old:
        specifier: npm:lodash@4.17.15
        version: lodash@4.17.15
    devDependencies:
      webpack:
        specifier: ^5.0.0
        version: 5.75.0
packages:
  next@14.0.0: {resolution: {integrity: x}}
  postcss@8.4.31: {resolution: {integrity: x}}
  postcss@8.5.0: {resolution: {integrity: x}}
  nanoid@3.3.6: {resolution: {integrity: x}}
  lodash@4.17.15: {resolution: {integrity: x}}
  webpack@5.75.0: {resolution: {integrity: x}}
snapshots:
  next@14.0.0(react@18.2.0): {dependencies: {postcss: 8.4.31}}
  postcss@8.4.31: {dependencies: {nanoid: 3.3.6}}
  postcss@8.5.0: {}
  nanoid@3.3.6: {}
  lodash@4.17.15: {}
  webpack@5.75.0: {dependencies: {postcss: 8.5.0}}
'''
PNPM_6 = '''lockfileVersion: '6.0'
dependencies:
  next: {specifier: 14.0.0, version: 14.0.0(react@18.2.0)}
  old: {specifier: 'npm:lodash@4.17.15', version: /lodash@4.17.15}
devDependencies:
  webpack: {specifier: ^5.0.0, version: 5.75.0}
packages:
  /next@14.0.0(react@18.2.0): {resolution: {integrity: x}, dependencies: {postcss: 8.4.31}}
  /postcss@8.4.31: {resolution: {integrity: x}, dependencies: {nanoid: 3.3.6}}
  /postcss@8.5.0: {resolution: {integrity: x}, dev: true}
  /nanoid@3.3.6: {resolution: {integrity: x}}
  /lodash@4.17.15: {resolution: {integrity: x}}
  /webpack@5.75.0: {resolution: {integrity: x}, dev: true, dependencies: {postcss: 8.5.0}}
'''
PNPM_5 = '''lockfileVersion: 5.4
specifiers: {next: 14.0.0}
dependencies: {next: 14.0.0_react@18.2.0, old: /lodash/4.17.15}
devDependencies: {webpack: 5.75.0}
packages:
  /next/14.0.0_react@18.2.0: {resolution: {integrity: x}, dependencies: {postcss: 8.4.31}}
  /postcss/8.4.31: {resolution: {integrity: x}, dependencies: {nanoid: 3.3.6}}
  /postcss/8.5.0: {resolution: {integrity: x}}
  /nanoid/3.3.6: {resolution: {integrity: x}}
  /lodash/4.17.15: {resolution: {integrity: x}}
  /webpack/5.75.0: {resolution: {integrity: x}, dependencies: {postcss: 8.5.0}}
'''


def write(folder, **files):
    folder.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        name = {"npmrc": ".npmrc"}.get(name, name.replace("__", "-").replace("_json", ".json").replace("_lock", ".lock").replace("_yaml", ".yaml"))
        (folder / name).write_text(content if isinstance(content, str) else json.dumps(content))


def only(root, project="app"):
    apps, problems = Projects(root).load(project)
    assert len(apps) == 1 and not problems
    return apps[0]


def test_composer(tmp_path):
    write(tmp_path / "app", composer_json=COMPOSER_JSON, composer_lock=COMPOSER_LOCK)
    found = only(tmp_path).dependencies[0]
    packages = {p.name: p for p in found.packages}
    assert packages["laravel/framework"].direct and not packages["laravel/framework"].dev
    # acme/billing needs illuminate/support, which laravel/framework provides.
    assert packages["symfony/mime"].via == ("acme/billing", "laravel/framework")
    assert packages["phpunit/phpunit"].dev and packages["phpunit/phpunit"].direct
    assert found.unchecked == {"acme/billing": PRIVATE, "acme2/fork": "not a released version"}


@pytest.mark.parametrize("name, lock", [
    ("package-lock.json", json.dumps(NPM_V3)), ("npm-shrinkwrap.json", json.dumps(NPM_V1)), ("yarn.lock", YARN_1),
    ("yarn.lock", BERRY), ("pnpm-lock.yaml", PNPM_9), ("pnpm-lock.yaml", PNPM_6), ("pnpm-lock.yaml", PNPM_5),
], ids=["npm3", "npm1", "yarn1", "berry", "pnpm9", "pnpm6", "pnpm5"])
def test_every_npm_lockfile_gives_the_same(tmp_path, name, lock):
    write(tmp_path / "app", package_json=PACKAGE_JSON)
    (tmp_path / "app" / name).write_text(lock)
    app = only(tmp_path)
    assert not app.problems and not app.dependencies[0].unchecked
    assert [(p.name, p.version, p.direct, p.dev, p.via, p.alias) for p in app.dependencies[0].packages] == [
        ("lodash", "4.17.15", True, False, (), "old"),
        ("nanoid", "3.3.6", False, False, ("next",), None),
        ("next", "14.0.0", True, False, (), None),
        ("postcss", "8.4.31", False, False, ("next",), None),
        ("postcss", "8.5.0", False, True, ("webpack",), None),
        ("webpack", "5.75.0", True, True, (), None),
    ]


def test_without_a_lockfile_versions_are_estimated(tmp_path):
    write(tmp_path / "app", composer_json=COMPOSER_JSON, package_json={"dependencies": {"next": "^14.1.0", "x": "latest"}})
    composer, npm = only(tmp_path).dependencies
    assert composer.estimated and npm.estimated
    assert ("laravel/framework", "10.0.0") in [(p.name, p.version) for p in composer.packages]
    assert [(p.name, p.version) for p in npm.packages] == [("next", "14.1.0")] and "x" in npm.unchecked


def test_private_packages_are_not_checked(tmp_path):
    write(tmp_path / "app", package_json={"dependencies": {"@acme/ui": "^1.0.0", "next": "^14.0.0"}},
          npmrc="@acme:registry=https://npm.acme.example/\n//npm.acme.example/:_authToken=secret\n")
    write(tmp_path / "php", composer_json={"require": {"a/b": "^1.0"}, "repositories": [{"type": "vcs", "url": "git@x"}]})
    apps, _ = Projects(tmp_path).load()
    assert apps[0].dependencies[0].unchecked == {"@acme/ui": PRIVATE} and apps[1].dependencies[0].unchecked == {"a/b": PRIVATE}
    lock = {"packages": {"": {}, "node_modules/hidden": {"version": "1.0.0", "resolved": "https://npm.acme.example/hidden.tgz"}}}
    write(tmp_path / "locked", package_json={"dependencies": {"hidden": "1"}}, package__lock_json=lock)
    assert only(tmp_path, "locked").dependencies[0].unchecked == {"hidden": PRIVATE}


def test_dangerous_names_are_refused(tmp_path):
    write(tmp_path / "app", package_json={"dependencies": {"x; rm -rf ~": "1.0.0", "../../etc": "1.0.0", "$(id)": "1.0.0"}})
    found = only(tmp_path).dependencies[0]
    assert not found.packages and set(found.unchecked.values()) == {"unusual package name"}


def test_nested_apps_and_skipped_folders(tmp_path):
    for path in ("mono", "mono/frontend", "mono/vendor/x", "mono/node_modules/y", "mono/.hidden", "mono/a/b/c/d", "mono/a/b/c/d/e"):
        write(tmp_path / path, package_json={"dependencies": {"next": "14.0.0"}})
    apps, _ = Projects(tmp_path).load()
    assert [app.path for app in apps] == ["mono", "mono/a/b/c/d", "mono/frontend"]


def test_workspaces_use_the_lockfile_above(tmp_path):
    write(tmp_path / "app", package_json={"workspaces": ["packages/*"]}, yarn_lock=YARN_1)
    write(tmp_path / "app" / "packages" / "web", package_json=PACKAGE_JSON)
    write(tmp_path / "app" / "tool", package_json={"dependencies": {"next": "14.0.0"}})
    apps, _ = Projects(tmp_path).load()
    assert [app.path for app in apps] == ["app", "app/tool"]
    assert {p.name for p in apps[0].dependencies[0].packages if p.direct} == {"next", "lodash", "webpack"}


def test_only_the_current_release_counts(tmp_path):
    for release in ("1", "2"):
        write(tmp_path / "app" / "releases" / release, package_json={"dependencies": {"next": f"{release}4.0.0"}})
    (tmp_path / "app" / "current").symlink_to("releases/1")
    app = only(tmp_path)
    assert app.path == "app/current" and app.dependencies[0].packages[0].version == "14.0.0"


def test_links_cannot_lead_outside(tmp_path):
    outside, root = tmp_path / "outside", tmp_path / "root"
    write(outside, package_json={"dependencies": {"next": "14.0.0"}}, secret="secret")
    write(root / "app", composer_json={"require": {}})
    (root / "app" / "composer.lock").symlink_to(outside / "secret")
    (root / "linked").symlink_to(outside)
    apps, problems = Projects(root).load()
    assert len(apps) == 1 and "outside the projects folder" in apps[0].problems[0] and "outside" in problems[0]


@pytest.mark.parametrize("lock", ["{", "[]", "", '{"packages": 5}', '{"packages": {"node_modules/x": 3}}', "[" * 100_000])
def test_broken_lockfiles_are_reported_not_ignored(tmp_path, lock):
    write(tmp_path / "app", package_json={"dependencies": {"next": "14.0.0"}}, package__lock_json=lock)
    app = only(tmp_path)
    assert app.problems or app.dependencies[0].unchecked["next"] == MISSING


def test_named_pipe_does_not_hang(tmp_path):
    write(tmp_path / "app", package_json=PACKAGE_JSON)
    os.mkfifo(tmp_path / "app" / "yarn.lock")
    assert "not a normal file" in only(tmp_path).problems[0]


def test_unreadable_files_are_reported(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root can read everything")
    write(tmp_path / "app", package_json=PACKAGE_JSON, yarn_lock=YARN_1)
    (tmp_path / "app" / "yarn.lock").chmod(0)
    assert only(tmp_path).problems == ["NOT CHECKED: yarn.lock cannot be read (Permission denied)"]
    write(tmp_path / "closed")
    (tmp_path / "closed").chmod(0)
    assert "closed: cannot be read" in str(Projects(tmp_path).load()[1])
    (tmp_path / "closed").chmod(0o700)


def test_unknown_project(tmp_path):
    with pytest.raises(ProjectError, match="no project '../x'"):
        Projects(tmp_path).load("../x")
    with pytest.raises(ProjectError, match="Cannot list"):
        Projects(tmp_path / "missing").load()
