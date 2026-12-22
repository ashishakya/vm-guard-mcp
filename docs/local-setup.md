# Local setup: try VM Guard on your own computer

Do this before the [VM setup](setup-guide.md). Stage 1 tests the scanner. Stage 2 adds the web address and Google
sign-in that the VM uses.

You need [uv](https://docs.astral.sh/uv/getting-started/installation/), Claude Code, this repository, and a folder with
some Laravel, Next.js or other Composer and npm projects in it. Replace these wherever you see them:

| Placeholder | Meaning |
|---|---|
| `/path/to/vm-guard-mcp` | This repository's folder |
| `/path/to/projects` | The folder that holds your projects. Each folder in it is a project |

A scan sends public package names and versions to the vulnerability databases, but not your code or project names.

## Stage 1: the scanner

1. Run the tests:

   ```
   cd /path/to/vm-guard-mcp
   uv run pytest
   ```

   ✅ Every test passes.

2. Connect it to Claude Code, in the same folder:

   ```
   claude mcp add vm-guard --env VM_GUARD_PROJECTS_DIR=/path/to/projects -- uv run --directory /path/to/vm-guard-mcp vm-guard-mcp
   ```

3. Start a new Claude Code session in that folder and type `/mcp`. ✅ `vm-guard` is connected.

4. Ask "List my projects with vm-guard", then "Which projects are at risk?", then "Scan PROJECT and suggest upgrades".
   ✅ Each vulnerable package has a severity, and a version to move to if one fixes it.

5. Compare one project with the official tools. Both commands only report:

   ```
   composer audit --locked              # in a project with a composer.lock
   npm audit --package-lock-only        # in a project with a package-lock.json
   ```

   ✅ They name the same packages. `npm audit` also lists packages that only depend on a vulnerable one.

## Stage 2: the web address and Google sign-in

1. In your Google OAuth client, add this under **Authorized redirect URIs**. The [VM setup](setup-guide.md#1-what-you-need-first)
   says how to create a client.

   ```
   http://localhost:8010/google/callback
   ```

2. Create the settings, outside the repository. Use the email of the Google account you will sign in with:

   ```
   mkdir -p ~/.config/vm-guard/state
   echo "you@example.com" > ~/.config/vm-guard/allowed-emails
   touch ~/.config/vm-guard/env && chmod 600 ~/.config/vm-guard/env
   nano ~/.config/vm-guard/env
   ```

   Paste this into `env`, and fill in the projects folder and the two Google values. Never commit this file:

   ```
   VM_GUARD_WEB_URL=http://localhost:8010
   VM_GUARD_WEB_PORT=8010
   VM_GUARD_PROJECTS_DIR=/path/to/projects
   VM_GUARD_GOOGLE_CLIENT_ID=
   VM_GUARD_GOOGLE_CLIENT_SECRET=
   VM_GUARD_ALLOWED_EMAILS_FILE=$HOME/.config/vm-guard/allowed-emails
   VM_GUARD_STATE_DIR=$HOME/.config/vm-guard/state
   ```

3. Start the server in this repository's folder, and leave the terminal open:

   ```
   sh -c 'set -a; . "$HOME/.config/vm-guard/env"; exec uv run vm-guard-mcp --web'
   ```

   ✅ It says `serving http://localhost:8010/mcp on port 8010 to 1 allowed email(s)`.

4. In a second terminal, in the same folder:

   ```
   claude mcp add --transport http vm-guard-web http://localhost:8010/mcp
   ```

   Start a new Claude Code session, type `/mcp`, choose `vm-guard-web` and sign in with Google.
   ✅ "Which projects are at risk?" gives the same answer as in stage 1.

5. Check the email list: put `#` in front of your email in `allowed-emails`. ✅ The next request is refused, without a
   restart. Remove the `#` again and sign in from `/mcp`.

## If something fails

| What you see | What to do |
|---|---|
| `vm-guard` is not in `/mcp` | Start Claude Code in the folder where you ran `claude mcp add`, or add it again with `--scope user` |
| "Cannot list the projects" | Check the path in `VM_GUARD_PROJECTS_DIR` |
| `NOT CHECKED` or `not_checked` | The text next to it says why. It never means that a package is safe |
| Google says `redirect_uri_mismatch` | The redirect URI in step 1 must be exactly the same, including `http` and the port |
| "You don't have access" | Add that email to `allowed-emails` |
| "address already in use" | Change the port in both settings, the redirect URI and the `claude mcp add` command |

## Clean up

Press `Ctrl+C` in the server's terminal, then run:

```
claude mcp remove vm-guard
claude mcp remove vm-guard-web
```
