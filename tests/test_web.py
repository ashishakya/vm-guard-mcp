"""Web mode over real HTTP, with a stand-in for Google."""

import asyncio
import base64
import hashlib
import json
import re
import socket
import threading
import time
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.auth import OAuthClientProvider
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.auth import AuthorizationCodeResult, OAuthClientMetadata
from pydantic import AnyUrl

from vm_guard_mcp import signin
from vm_guard_mcp.google import GoogleError, GoogleLogin
from vm_guard_mcp.lookups import Lookups
from vm_guard_mcp.projects import Projects
from vm_guard_mcp.scanner import Scanner
from vm_guard_mcp.store import Store
from vm_guard_mcp.web import AllowedEmails, WebConfig, create_app

REDIRECT = "http://localhost:5555/callback"
VERIFIER = "v" * 50
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip("=")


class FakeGoogle(GoogleLogin):
    person = "owner@example.com"

    async def email(self, code, code_verifier, nonce):
        if code != "google-code":
            raise GoogleError("bad code")
        return self.person


class Site:
    def __init__(self, root):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.url = f"http://localhost:{port}"
        self.emails = root / "emails"
        self.emails.write_text("# team\nOwner@Example.com  # the owner\nmate@example.com\n")
        shop = root / "www" / "shop"
        shop.mkdir(parents=True)
        (shop / "package.json").write_text('{"dependencies": {"next": "^14.0.0"}}')
        self.state = root / "state"
        self.state.mkdir()
        config = WebConfig(self.url, "id", "secret", self.emails, self.state, port)
        self.google = FakeGoogle("id", "secret", self.url + signin.CALLBACK_PATH)
        app = create_app(config, Scanner(Projects(root / "www"), Lookups()), self.google)
        self.server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
        self.thread = threading.Thread(target=self.server.run)
        self.thread.start()
        while not self.server.started:
            time.sleep(0.01)

    def browser(self):
        return httpx2.Client(base_url=self.url)

    def register(self, http, redirect=REDIRECT, **extra):
        return http.post("/register", json={"redirect_uris": [redirect], "token_endpoint_auth_method": "none", **extra})

    def start(self, http, **extra):
        """Up to the approval page. Returns the client id and the page."""
        client_id = self.register(http, client_name="<b>Claude</b>").json()["client_id"]
        page = http.get("/authorize", params={
            "client_id": client_id, "redirect_uri": REDIRECT, "response_type": "code", "state": "s1",
            "code_challenge": CHALLENGE, "code_challenge_method": "S256", **extra,
        })
        if page.headers["location"].startswith(self.url):
            page = http.get(page.headers["location"])
        return client_id, page

    def to_google(self, http, page):
        request = re.search(r'name="request" value="([^"]+)"', page.text)[1]
        return http.post("/login", data={"request": request})

    def callback(self, http, to_google, code="google-code"):
        state = parse_qs(urlsplit(to_google.headers["location"]).query)["state"][0]
        return http.get(signin.CALLBACK_PATH, params={"state": state, "code": code})

    def code(self, http):
        client_id, page = self.start(http)
        back = self.callback(http, self.to_google(http, page))
        assert back.status_code == 302 and back.headers["location"].startswith(REDIRECT + "?")
        query = parse_qs(urlsplit(back.headers["location"]).query)
        assert query["state"] == ["s1"]
        return client_id, query["code"][0]

    def exchange(self, http, client_id, code, verifier=VERIFIER):
        return http.post("/token", data={
            "grant_type": "authorization_code", "client_id": client_id, "code": code,
            "redirect_uri": REDIRECT, "code_verifier": verifier,
        })

    def refresh(self, http, client_id, token):
        return http.post("/token", data={"grant_type": "refresh_token", "client_id": client_id, "refresh_token": token})

    def login(self, http):
        client_id, code = self.code(http)
        return client_id, self.exchange(http, client_id, code).json()

    def use(self, http, token=None, **headers):
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return http.post("/mcp", headers={"Accept": "application/json, text/event-stream", **headers}, json={
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
        })


@pytest.fixture
def site(tmp_path):
    site = Site(tmp_path)
    yield site
    site.server.should_exit = True
    site.thread.join()


@pytest.fixture
def http(site):
    with site.browser() as http:
        yield http


def test_a_real_mcp_client_signs_in_and_uses_a_tool(site, http, caplog):
    caplog.set_level("INFO", "vm_guard_mcp.access")

    class Memory:
        tokens = client = None
        async def get_tokens(self): return self.tokens
        async def set_tokens(self, tokens): self.tokens = tokens
        async def get_client_info(self): return self.client
        async def set_client_info(self, client): self.client = client

    result = {}

    async def open_browser(url):
        def browse():
            back = site.callback(http, site.to_google(http, http.get(url, follow_redirects=True)))
            result.update({k: v[0] for k, v in parse_qs(urlsplit(back.headers["location"]).query).items()})
        await asyncio.to_thread(browse)

    async def wait_for_callback():
        return AuthorizationCodeResult(**result)

    async def scenario():
        auth = OAuthClientProvider(
            f"{site.url}/mcp", OAuthClientMetadata(client_name="Test", redirect_uris=[AnyUrl(REDIRECT)]),
            Memory(), open_browser, wait_for_callback,
        )
        async with httpx2.AsyncClient(auth=auth, timeout=20) as web:
            async with Client(streamable_http_client(f"{site.url}/mcp", http_client=web)) as client:
                reply = await client.call_tool("list_projects", {})
                return json.loads(reply.content[0].text)

    listed = asyncio.run(scenario())
    assert listed["projects"][0]["project"] == "shop"
    assert "'owner@example.com' used list_projects" in caplog.text


def test_no_login_no_answers(site, http):
    for token in (None, "wrong"):
        reply = site.use(http, token)
        assert reply.status_code == 401
        assert f"{site.url}/.well-known/oauth-protected-resource/mcp" in reply.headers["www-authenticate"]
    _, tokens = site.login(http)
    assert site.use(http, tokens["access_token"]).status_code == 200
    assert site.use(http, tokens["refresh_token"]).status_code == 401


def test_stranger_is_refused(site, http):
    site.google.person = "stranger@example.com"
    _, page = site.start(http)
    reply = site.callback(http, site.to_google(http, page))
    assert reply.status_code == 403 and "stranger@example.com is not on the list" in reply.text
    assert "code=" not in reply.text


def test_removed_person_loses_access_at_once(site, http):
    client_id, tokens = site.login(http)
    other_client, code = site.code(http)
    site.emails.write_text("mate@example.com\n")
    assert site.use(http, tokens["access_token"]).status_code == 401
    assert site.refresh(http, client_id, tokens["refresh_token"]).status_code == 400
    assert site.exchange(http, other_client, code).status_code == 400
    site.emails.unlink()
    assert site.use(http, tokens["access_token"]).status_code == 401


def test_logins_expire_and_can_be_renewed(site, http, monkeypatch):
    client_id, tokens = site.login(http)
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now + signin.ACCESS_LIFETIME + 5)
    assert site.use(http, tokens["access_token"]).status_code == 401
    renewed = site.refresh(http, client_id, tokens["refresh_token"]).json()
    assert site.use(http, renewed["access_token"]).status_code == 200
    # The old one works for a moment, for other Claude windows, and then never again.
    assert site.refresh(http, client_id, tokens["refresh_token"]).status_code == 200
    monkeypatch.setattr(time, "time", lambda: now + signin.ACCESS_LIFETIME + 5 + signin.REFRESH_GRACE + 5)
    assert site.refresh(http, client_id, tokens["refresh_token"]).status_code == 400
    monkeypatch.setattr(time, "time", lambda: now + 2 * signin.REFRESH_LIFETIME)
    assert site.refresh(http, client_id, renewed["refresh_token"]).status_code == 400


def test_signing_out_revokes_the_whole_login(site, http):
    client_id, tokens = site.login(http)
    # The SDK insists on the client_secret field, even from apps that have none.
    http.post("/revoke", data={"client_id": client_id, "client_secret": "", "token": tokens["refresh_token"]})
    assert site.use(http, tokens["access_token"]).status_code == 401


def test_code_works_once_and_only_with_its_verifier(site, http):
    client_id, code = site.code(http)
    assert site.exchange(http, client_id, code, "w" * 50).status_code == 400
    assert site.exchange(http, client_id, code).status_code == 400
    client_id, code = site.code(http)
    assert site.exchange(http, client_id, code).status_code == 200
    assert site.exchange(http, client_id, code).status_code == 400


def test_sign_in_cannot_be_finished_in_another_browser(site, http):
    _, page = site.start(http)
    to_google = site.to_google(http, page)
    with site.browser() as victim:
        assert site.callback(victim, to_google).status_code == 400
        _, page = site.start(http)
        assert site.to_google(victim, page).status_code == 400


def test_google_reply_works_once_and_errors_are_refused(site, http):
    _, page = site.start(http)
    to_google = site.to_google(http, page)
    assert site.callback(http, to_google, code="forged").status_code == 403
    assert site.callback(http, to_google).status_code == 400
    assert http.get(signin.CALLBACK_PATH, params={"state": "x", "code": "google-code"}).status_code == 400


@pytest.mark.parametrize("redirect", [
    "https://evil.example/callback", "http://localhost@evil.example/", "http://localhost.evil.example/",
    "https://claude.ai.evil.example/api/mcp/auth_callback", "https://claude.ai/other", "http://192.168.1.5/cb",
    "javascript:alert(1)",
])
def test_logins_are_never_sent_elsewhere(site, http, redirect):
    assert site.register(http, redirect).status_code == 400


@pytest.mark.parametrize("redirect", ["http://127.0.0.1:1/cb", "http://[::1]:1/cb", *signin.CLAUDE_CALLBACKS])
def test_claude_can_register(site, http, redirect):
    assert site.register(http, redirect).status_code == 201


def test_approval_page_is_safe(site, http):
    _, page = site.start(http)
    assert "&lt;b&gt;Claude&lt;/b&gt;" in page.text and "this computer" in page.text
    assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
    cookie = page.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie


def test_login_for_another_server_is_refused(site, http):
    _, reply = site.start(http, resource="https://other.example/mcp")
    assert "error=invalid_target" in reply.headers["location"]


def test_other_host_names_are_refused(site, http):
    _, tokens = site.login(http)
    assert site.use(http, tokens["access_token"], Host="evil.example").status_code == 421
    assert site.use(http, tokens["access_token"], Origin="https://evil.example").status_code == 403


def test_secrets_are_not_stored_readably(site, http):
    _, tokens = site.login(http)
    file = site.state / "signins.sqlite3"
    assert file.stat().st_mode & 0o077 == 0
    assert tokens["access_token"].encode() not in file.read_bytes()
    assert tokens["refresh_token"].encode() not in file.read_bytes()


def test_logins_survive_a_restart_and_spam_is_limited(tmp_path):
    store = Store(tmp_path / "s")
    store.put("client", "used", {"a": 1}, None)
    for n in range(5):
        store.put("client", f"spam{n}", {}, 100 + n)
    store.keep_newest("client", 2)
    again = Store(tmp_path / "s")
    assert again.get("client", "used") == {"a": 1}
    assert [again.get("client", f"spam{n}") is not None for n in range(5)] == [False, False, False, True, True]


# Google

def google_reply(**changes):
    claims = {"iss": "https://accounts.google.com", "aud": "id", "exp": time.time() + 60, "nonce": "n",
              "email": "Owner@Example.com", "email_verified": True, **changes}
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    transport = httpx2.MockTransport(lambda request: httpx2.Response(200, json={"id_token": f"h.{body}.s"}))
    return asyncio.run(GoogleLogin("id", "secret", "https://x/cb", transport).email("c", "v", "n"))


def test_google_email():
    assert google_reply() == "owner@example.com"


@pytest.mark.parametrize("changes", [
    {"aud": "other"}, {"iss": "https://evil.example"}, {"exp": 1}, {"nonce": "other"},
    {"email_verified": False}, {"email_verified": "true"}, {"email": None},
])
def test_google_replies_that_prove_nothing(changes):
    with pytest.raises(GoogleError):
        google_reply(**changes)


def test_google_error_replies():
    for handler in (lambda r: httpx2.Response(400), lambda r: httpx2.Response(200, text="?"), lambda r: httpx2.Response(200, json=[])):
        with pytest.raises(GoogleError):
            asyncio.run(GoogleLogin("id", "s", "https://x/cb", httpx2.MockTransport(handler)).email("c", "v", "n"))


# Settings

ENV = {
    "VM_GUARD_WEB_URL": "https://guard.example.com/", "VM_GUARD_GOOGLE_CLIENT_ID": "i",
    "VM_GUARD_GOOGLE_CLIENT_SECRET": "s", "VM_GUARD_ALLOWED_EMAILS_FILE": "/e", "VM_GUARD_STATE_DIR": "/s",
}


def test_settings():
    config = WebConfig.from_env(ENV)
    assert (config.url, config.port) == ("https://guard.example.com", 8010)
    for name in ENV:
        with pytest.raises(ValueError, match=name):
            WebConfig.from_env({**ENV, name: ""})


@pytest.mark.parametrize("url", ["http://guard.example.com", "guard.example.com", "https://guard.example.com/mcp", "https://"])
def test_bad_urls(url):
    with pytest.raises(ValueError):
        WebConfig.from_env({**ENV, "VM_GUARD_WEB_URL": url})


def test_empty_list_lets_nobody_in(tmp_path):
    (tmp_path / "e").write_text("\n# nobody\n")
    allowed = AllowedEmails(tmp_path / "e")
    assert "" not in allowed and "# nobody" not in allowed
