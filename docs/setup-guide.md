# Setup guide: VM Guard on your VM

To try it on your own computer first, see the [local setup](local-setup.md).

The server runs on the VM and reads the projects there. Claude Code reaches it at an HTTPS address, through a
Cloudflare tunnel. People sign in with Google, and only emails on your list get in.

```
Claude Code ──https──> guard.example.com ──> Cloudflare ──tunnel──> VM: vm-guard-mcp ──reads──> /home/user1/projects
```

Replace `guard.example.com` with your address everywhere. The commands assume Ubuntu or Debian, and need a terminal on
the VM with `sudo`, such as your provider's web console.

**What has been tested:** the scanner, the sign-in with a stand-in for Google, and web mode on a laptop. These steps have
not been run on a VM yet, so check the ✅ result after each one.

## 1. What you need first

- **The tunnel's address**, such as `guard.example.com`. It must stay the same: Google refuses a sign-in from any other.
  A quick tunnel (`trycloudflare.com`) gets a new address at each start, so use a named tunnel.
- **A Google OAuth client.** In the [Google Cloud console](https://console.cloud.google.com/auth/overview), under
  **Clients**, create one of type **Web application**, or use the one from `pluscloud-logger-mcp`. Add this to its
  **Authorized redirect URIs**:

  ```
  https://guard.example.com/google/callback
  ```

  Keep the client secret out of git and chats.

## 2. Check that the VM can reach the sources

On the VM:

```
for url in https://api.osv.dev/v1/vulns/GHSA-67hx-6x53-jw92 https://packagist.org/packages/list.json?vendor=laravel \
  https://repo.packagist.org/p2/laravel/framework.json https://registry.npmjs.org/next/latest \
  https://endoflife.date/api/v1/products/laravel https://api.first.org/data/v1/epss?cve=CVE-2025-29927 \
  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json \
  https://accounts.google.com/.well-known/openid-configuration; do
  curl -s -o /dev/null -m 20 -w "%{http_code} $url\n" "$url"
done
curl -s -o /dev/null -m 20 -w '%{http_code} https://oauth2.googleapis.com/token\n' -X POST https://oauth2.googleapis.com/token
```

✅ Every line starts with `200`, except the last one: any code but `000` is fine there. `000` means that a firewall blocks it.

## 3. Install the server

On your computer, in this repository's folder:

```
uv build --wheel
```

Bring `dist/vm_guard_mcp-0.1.0-py3-none-any.whl` and the three files in `deploy/` to `/tmp` on the VM, in the way you
usually copy files there. Then on the VM, after [installing uv](https://docs.astral.sh/uv/getting-started/installation/):

```
sudo useradd --system --no-create-home --shell /usr/sbin/nologin vm-guard

sudo env UV_TOOL_DIR=/opt/vm-guard/tools UV_TOOL_BIN_DIR=/usr/local/bin UV_PYTHON_INSTALL_DIR=/opt/vm-guard/python \
  "$(command -v uv)" tool install --managed-python --force /tmp/vm_guard_mcp-0.1.0-py3-none-any.whl
```

✅ It says `Installed 1 executable: vm-guard-mcp`.

## 4. Fill in the settings

```
sudo install -d -m 755 /etc/vm-guard
sudo install -m 600 /tmp/env.example /etc/vm-guard/env
sudo install -m 644 /tmp/allowed-emails.example /etc/vm-guard/allowed-emails
sudo nano /etc/vm-guard/env
sudo nano /etc/vm-guard/allowed-emails
```

Set the address, the Google client ID and the secret in `env`. Replace the example addresses in `allowed-emails`.

## 5. Let it read the projects, and nothing more

The server's user needs to list the project folders and read the dependency files. See if it already can:

```
sudo -u vm-guard find /home/user1/projects -maxdepth 2 \( -name 'composer.*' -o -name 'package*.json' \)
```

✅ It lists the dependency files of every project, without "Permission denied". If so, go to step 6. If not:

```
sudo apt install acl
sudo setfacl -m u:vm-guard:x /home/user1
sudo find /home/user1/projects \( -name vendor -o -name node_modules -o -name .git -o -name storage \) -prune \
  -o -type d -exec setfacl -m u:vm-guard:rx {} +
sudo find /home/user1/projects \( -name vendor -o -name node_modules -o -name .git -o -name storage \) -prune \
  -o -type f \( -name composer.json -o -name composer.lock -o -name package.json -o -name package-lock.json \
  -o -name npm-shrinkwrap.json -o -name yarn.lock -o -name pnpm-lock.yaml -o -name pnpm-workspace.yaml \
  -o -name .npmrc -o -name .yarnrc.yml \) -exec setfacl -m u:vm-guard:r {} +
```

This adds read access only, and only for these files: not for `.env`. Run it again for new projects. If a scan reports
that a file "cannot be read", an update replaced that file, so run it again then too.

## 6. Start it

```
sudo cp /tmp/vm-guard.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now vm-guard
sudo journalctl -u vm-guard -n 20
curl -s -o /dev/null -w '%{http_code}\n' -X POST -H 'Host: guard.example.com' http://127.0.0.1:8010/mcp
```

✅ The log says `serving https://guard.example.com/mcp on port 8010 to N allowed email(s)`, and `curl` prints `401`,
which means "log in first".

## 7. Connect the tunnel

Point your tunnel's hostname at `http://localhost:8010`. With a settings file, that is:

```
ingress:
  - hostname: guard.example.com
    service: http://localhost:8010
  - service: http_status:404
```

Then from your own computer:

```
curl -s -o /dev/null -w '%{http_code}\n' -X POST https://guard.example.com/mcp
```

| Code | Meaning |
|---|---|
| `401` | ✅ Everything works |
| `530` | The tunnel is not connected |
| `502` | The tunnel works, but the server isn't running |
| `421` | The address differs from `VM_GUARD_WEB_URL` |
| `403` | Cloudflare blocks the request: turn off Bot Fight Mode under **Security → Bots** |

## 8. Connect Claude Code

Each person on the list runs this, opens `/mcp` in Claude Code, chooses `vm-guard` and signs in with Google:

```
claude mcp add --scope user --transport http vm-guard https://guard.example.com/mcp
```

Then ask "Which projects on the VM are at risk?" ✅ You see every project.

To remove someone, delete their line in `/etc/vm-guard/allowed-emails`. It applies at once.

## Update or remove it

To update, build and copy the new wheel, run the `uv tool install` command from step 3 again, then
`sudo systemctl restart vm-guard`. To stop it for good: `sudo systemctl disable --now vm-guard`.
