# vm-guard-mcp

A read-only MCP server that finds known vulnerabilities in the Composer and npm packages of the projects on a VM,
and suggests which version to move to. It is made for Laravel and Next.js, and works for any project with a
`composer.json` or `package.json`. See [the plan](docs/plan.md) for the reasoning.

**It only reads and suggests.** It has no tool that changes anything, and it never runs `composer`, `npm`, a shell or
project code. Suggested commands are text, for a person to review and run.

## Use it

- **On your own computer**, to try it first: [local setup](docs/local-setup.md).
- **On the VM**, for you and your team: [VM setup guide](docs/setup-guide.md).

The shortest way to try it, with projects in a local folder:

```
claude mcp add vm-guard --env VM_GUARD_PROJECTS_DIR=/path/to/projects -- uv run --directory /path/to/vm-guard-mcp vm-guard-mcp
```

Then ask Claude "Which projects are at risk?" or "What should I update first in shop?"

## Tools

| Tool | Purpose |
|---|---|
| `list_projects` | Projects, their dependency files and number of packages |
| `scan_all` | A short summary of every project, most urgent first |
| `scan_project` | Each vulnerable package: advisories, severity, what requires it, and the version to move to |
| `suggest_upgrades` | The same packages as a to-do list, with commands as text |
| `get_advisory` | One advisory in full |

Each package gets up to two suggestions:

- `patch_version`: the smallest update on the same major version that fixes the most. Below 1.0, "major" means the minor version.
- `required_upgrade`: the lowest newer major version that fixes more. It appears only when the patch version isn't enough.

## What needs attention first

Each vulnerable package gets an `attention` score from 1 to 10, a rank in its app, a level and the reasons.
`needs_attention_first` lists the 10 most urgent packages of all apps of a project together, with one row for
a package that several apps use in the same version.

| Part of the score | Points |
|---|---|
| Severity | critical 7, high 5, moderate 3, low 1, unknown 5 |
| Chance of attack in 30 days (EPSS) | 0 to 2: 2 × the square root of the chance |
| Not marked as development only | 1 |
| Used in attacks (CISA KEV) | The score becomes 10, or 9.5 for development only. All others stop at 9.4 |

| Score | Level |
|---|---|
| 8 to 10 | fix now |
| 6 to 7.9 | fix soon |
| 4 to 5.9 | plan a fix |
| 1 to 3.9 | low |

A package gets the score of its most urgent advisory, named in `because_of`. The score doesn't know how a project uses
a package, so it is an order to work in, not proof that an attack is possible. The points are in
[`attention.py`](src/vm_guard_mcp/attention.py).

## Where the answers come from

| Source | Used for |
|---|---|
| `api.osv.dev` | Known vulnerabilities, Composer and npm |
| `packagist.org` | Known vulnerabilities, Composer. Recent ones are often here before OSV.dev has them |
| `repo.packagist.org`, `registry.npmjs.org` | Released versions, and the PHP or Node.js version each one needs |
| `endoflife.date` | Whether the Laravel or Next.js version still gets security fixes |
| `www.cisa.gov`, `api.first.org` | Whether a problem is used in attacks (KEV), or is likely to be (EPSS) |

Only public package names, versions and advisory ids are sent. Packages from a private registry are not sent, and are
listed under `not_checked`. Answers are kept in memory for 6 hours.

## Settings

| Environment variable | Default |
|---|---|
| `VM_GUARD_PROJECTS_DIR` | `/home/user1/projects`. Every folder in it is a project |

Web mode (`vm-guard-mcp --web`) has more, listed in [`deploy/env.example`](deploy/env.example).

## Limits

- It reads lockfiles, not `vendor` or `node_modules`. If someone changed those by hand, the result differs from what runs.
- Without a lockfile it checks the lowest version each constraint allows and marks the result as estimated.
- Supported lockfiles: Composer, npm, Yarn and pnpm. Bun's are not: those projects are estimated from `package.json`.
- It doesn't check that a suggested version fits the other packages. Composer or npm will say so when you run the command.
- In a workspace, run a suggested npm, Yarn or pnpm command in the package that lists the dependency.
- Apps are found up to 4 folders below a project. With a `releases` folder and a `current` link, only `current` is checked.
- Private npm registries are recognised by the lockfile, or the project's `.npmrc` or `.yarnrc.yml`. A registry that is set
  only in a user's own `~/.npmrc` isn't seen, so without a lockfile those names would be sent.
- It covers project dependencies only: not Ubuntu packages, PHP itself, open ports or configuration.

## Develop

```
uv run pytest
```

The tests use no network. They include proof that a scan changes no file and starts no program.
