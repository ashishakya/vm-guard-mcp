# vm-guard-mcp

A read-only MCP server that finds known vulnerabilities in the Composer and npm packages of the projects on a VM,
and suggests which version to move to. It is made for Laravel and Next.js, and works for any project with a
`composer.json` or `package.json`. See [the plan](docs/plan.md) for the reasoning.

**It only reads and suggests.** It has no tool that changes anything, and it never runs `composer`, `npm`, a shell or
project code. Suggested commands are text, for a person to review and run.

## Use it

On the VM, for you and your team: follow the [setup guide](docs/setup-guide.md).

On this computer, for projects in a local folder:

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
