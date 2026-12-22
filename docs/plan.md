# Plan: vm-guard-mcp, a read-only dependency scanner for the projects on your VM

**Goal:** ask Claude "which projects on the VM are at risk?" and get each vulnerable package, its severity, and the version to move to.

## Read and suggest only
- It only reads dependency files and returns suggestions. No tool updates, installs, edits or deletes anything.
- It never runs a command: no `composer update`, `npm install`, `npm audit fix`, shell or project code.
- Update commands appear only as text for a person to review. The server also tells Claude not to run them.
- On the VM it runs as its own user, with read-only access to `/home/user1/projects`. It writes only to its own folder (sign-ins and cached lookups).
- Tests confirm that scans leave project files unchanged and that the server never starts another program.

## What it reads
- Every Laravel and Next.js project in `/home/user1/projects/*`, including apps in subfolders, but not `vendor` or `node_modules`.
- `composer.json` and `package.json` for direct dependencies.
- `composer.lock`, `package-lock.json`, `yarn.lock` and `pnpm-lock.yaml` for the exact installed versions. Without a lockfile, results are marked "estimated".

## Where it looks up risks
- OSV.dev for known vulnerabilities and fixed versions; Packagist and npm for available versions.
- endoflife.date for whether the Laravel or Next.js version is still supported.
- CISA KEV and EPSS for whether a flaw is being exploited or is likely to be, to rank what to fix first.
- Only public package names, versions and advisory IDs are sent out. Private packages are listed as unchecked.
- If a source is down, the result says "not checked", never "safe".

## What it suggests for each package
- **Patch version:** the smallest update that fixes the issues within the current major version.
- **Required upgrade:** the lowest major version that fixes the rest. For example, many Laravel 10.0.0 advisories are only fixed in 12.x or 13.x.
- For an indirect dependency, the direct package that pulls it in.

## Tools and access
- Tools: `list_projects`, `scan_project`, `scan_all`, `get_advisory`, `suggest_upgrades`.
- Installed on the VM, and reached from Claude Code at an HTTPS URL through your Cloudflare tunnel for testing. No SSH.
- Google sign-in with an allowed-emails list, reusing the code from `pluscloud-logger-mcp`.
- The VM needs outbound HTTPS to the sources above, Google sign-in and Cloudflare.

## Steps
1. Build project discovery and the lockfile readers in Python, with tests on sample projects.
2. Add the lookups, upgrade logic and tools. Check the results against `composer audit` and `npm audit` on this computer, never on the VM.
3. Add web mode with Google sign-in, and test it locally.
4. Write a setup guide, then install on the VM. This needs your tunnel URL and a Google OAuth client.

## Out of scope
- Anything other than project dependencies, such as Ubuntu packages, open ports, `APP_DEBUG` or `.env` files.
