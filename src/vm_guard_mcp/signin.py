"""Sign-in for web mode: Google says who someone is, the list of emails says if they may enter.

1. Claude sends the person's browser to /authorize, which the MCP SDK handles.
2. /login shows which app is asking, and waits for the person to continue.
3. Google confirms their email address and sends them back to /google/callback.
4. If the email is on the list, Claude gets a code that it exchanges for a login.

The list is checked again on every request, so removing someone takes effect at once.
"""

import base64
import hashlib
import hmac
import html
import logging
import secrets
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlencode

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.server.mcpserver import MCPServer
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyUrl
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from .google import GoogleError, GoogleLogin
from .store import Store

log = logging.getLogger("vm_guard_mcp.access")

CALLBACK_PATH = "/google/callback"
MINUTE, HOUR, DAY = 60, 3600, 86400
LOGIN_LIFETIME = 10 * MINUTE
CODE_LIFETIME = 5 * MINUTE
ACCESS_LIFETIME = HOUR
REFRESH_LIFETIME = 30 * DAY
REFRESH_GRACE = MINUTE  # several Claude windows can renew the same login at the same moment
MAX_UNUSED_CLIENTS = 1000  # anyone can register an app, so limit what is kept
MAX_CLIENT_BYTES = 10_000

LOOPBACK = ("localhost", "127.0.0.1", "[::1]")
CLAUDE_CALLBACKS = ("https://claude.ai/api/mcp/auth_callback", "https://claude.com/api/mcp/auth_callback")


def redirect_allowed(uri: AnyUrl) -> bool:
    """Logins only go to the person's own computer or to Claude's website."""
    return str(uri) in CLAUDE_CALLBACKS or (
        uri.scheme == "http" and uri.host in LOOPBACK and uri.username is None and uri.password is None
    )


class SignIn(OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]):
    def __init__(self, base_url: str, google: GoogleLogin, store: Store, is_allowed: Callable[[str], bool]) -> None:
        self.base_url = base_url
        self.resource = f"{base_url}/mcp"
        self.google = google
        self.store = store
        self.is_allowed = is_allowed
        self._secure = base_url.startswith("https://")
        # The __Host- prefix stops other subdomains from setting the cookie. It needs HTTPS.
        self._cookie = "__Host-login" if self._secure else "login"

    # Apps, such as one person's Claude Code

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        found = self.store.get("client", client_id)
        return OAuthClientInformationFull.model_validate(found) if found else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        if not client_info.redirect_uris or not all(map(redirect_allowed, client_info.redirect_uris)):
            raise RegistrationError("invalid_redirect_uri", "Only Claude and apps on your own computer can sign in.")
        if len(client_info.model_dump_json()) > MAX_CLIENT_BYTES:
            raise RegistrationError("invalid_client_metadata", "The registration is too large.")
        self._save_client(client_info, lifetime=DAY)
        self.store.keep_newest("client", MAX_UNUSED_CLIENTS)

    def _save_client(self, client: OAuthClientInformationFull, lifetime: float | None) -> None:
        assert client.client_id is not None
        self.store.put("client", client.client_id, client.model_dump(mode="json"), lifetime)

    # In the browser

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        if params.resource is not None and params.resource.rstrip("/") != self.resource:
            raise AuthorizeError("invalid_target", "This server can't issue logins for another address.")
        request_id = secrets.token_urlsafe(32)
        login = {"client_id": client.client_id, "client_name": client.client_name, "params": params.model_dump(mode="json")}
        self.store.put("login", request_id, login, LOGIN_LIFETIME)
        self.store.keep_newest("login", MAX_UNUSED_CLIENTS)
        return f"{self.base_url}/login?" + urlencode({"request": request_id})

    def add_routes(self, server: MCPServer) -> None:
        server.custom_route("/login", methods=["GET"])(self.show_login)
        server.custom_route("/login", methods=["POST"])(self.start_google)
        server.custom_route(CALLBACK_PATH, methods=["GET"])(self.finish_google)

    async def show_login(self, request: Request) -> Response:
        request_id = request.query_params.get("request", "")
        login = self.store.get("login", request_id)
        if login is None:
            return _expired()
        target = AnyUrl(login["params"]["redirect_uri"])
        where = "this computer" if target.host in LOOPBACK else target.host
        # Names are chosen by the app itself, so they prove nothing. The destination does.
        name = (login["client_name"] or "An app")[:80]
        response = _page(
            "Sign in to VM Guard",
            f"<p><b>{html.escape(name)}</b> on <b>{html.escape(str(where))}</b> wants to read the dependency risks of the projects on the server as you.</p>"
            "<p>Continue only if you just started this yourself, from Claude.</p>"
            f'<form method="post"><input type="hidden" name="request" value="{html.escape(request_id)}">'
            "<button>Continue with Google</button></form>",
        )
        # Ties the sign-in to this browser, so a link can't be started by one person and finished by another.
        if not request.cookies.get(self._cookie):
            response.set_cookie(
                self._cookie, secrets.token_urlsafe(32), max_age=HOUR, secure=self._secure, httponly=True, samesite="lax"
            )
        return response

    async def start_google(self, request: Request) -> Response:
        browser = request.cookies.get(self._cookie)
        form = await request.form(max_files=0, max_fields=5)
        login = self.store.take("login", str(form.get("request", "")))
        if not browser or login is None:
            return _expired()
        state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
        self.store.put("google", state, {**login, "nonce": nonce, "verifier": verifier, "browser": browser}, LOGIN_LIFETIME)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        return RedirectResponse(self.google.login_url(state, nonce, challenge), 303, headers={"Cache-Control": "no-store"})

    async def finish_google(self, request: Request) -> Response:
        login = self.store.take("google", request.query_params.get("state", ""))
        browser = request.cookies.get(self._cookie, "")
        if login is None or not hmac.compare_digest(browser.encode(), login["browser"].encode()):
            return _expired()
        params = AuthorizationParams.model_validate(login["params"])
        code = request.query_params.get("code")
        if not code:
            return self._refused(params, "Sign-in was cancelled", "Google did not sign you in.")
        try:
            email = await self.google.email(code, login["verifier"], login["nonce"])
        except GoogleError as error:
            log.warning("sign-in failed: %s", error)
            return self._refused(params, "Sign-in failed", "Google could not confirm who you are. Please try again.")
        if not self.is_allowed(email):
            log.warning("sign-in refused: %r is not on the list", email)
            return self._refused(
                params, "You don't have access", f"{email} is not on the list. Ask the person who runs this server to add it."
            )
        client = await self.get_client(login["client_id"])
        if client is None:
            return _expired()
        self._save_client(client, lifetime=None)
        log.info("%r signed in", email)
        own_code = secrets.token_urlsafe(32)
        self.store.put(
            "code",
            own_code,
            AuthorizationCode(
                code="",
                scopes=params.scopes or [],
                expires_at=time.time() + CODE_LIFETIME,
                client_id=login["client_id"],
                code_challenge=params.code_challenge,
                redirect_uri=params.redirect_uri,
                redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
                resource=self.resource,
                subject=email,
            ).model_dump(mode="json"),
            CODE_LIFETIME,
        )
        return RedirectResponse(
            construct_redirect_uri(str(params.redirect_uri), code=own_code, state=params.state),
            302,
            headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
        )

    def _refused(self, params: AuthorizationParams, title: str, text: str) -> Response:
        back = construct_redirect_uri(str(params.redirect_uri), error="access_denied", state=params.state)
        return _page(title, f'<p>{html.escape(text)}</p><p><a href="{html.escape(back)}">Return to Claude</a></p>', 403)

    # Logins held by Claude

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        # Deleted on first use, even if that fails, so a stolen code can't be tried repeatedly.
        found = self.store.take("code", authorization_code)
        return AuthorizationCode.model_validate({**found, "code": authorization_code}) if found else None

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        return self._issue(authorization_code, group=secrets.token_urlsafe(16))

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> RefreshToken | None:
        found = self._load("refresh", refresh_token)
        return RefreshToken.model_validate({**found, "token": refresh_token}) if found else None

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]
    ) -> OAuthToken:
        found = self._load("refresh", refresh_token.token)
        if found is None:
            raise TokenError("invalid_grant", "refresh token does not exist")
        self.store.expire_within("refresh", refresh_token.token, REFRESH_GRACE)
        return self._issue(refresh_token, group=found["group"])

    async def load_access_token(self, token: str) -> AccessToken | None:
        found = self._load("access", token)
        return AccessToken.model_validate({**found, "token": token}) if found else None

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        kind = "access" if isinstance(token, AccessToken) else "refresh"
        if found := self.store.get(kind, token.token):
            self.store.delete_group(found["group"])

    def _load(self, kind: str, token: str) -> dict[str, Any] | None:
        found = self.store.get(kind, token)
        return found if found and self.is_allowed(found["subject"]) else None

    def _issue(self, grant: AuthorizationCode | RefreshToken, group: str) -> OAuthToken:
        if grant.subject is None or not self.is_allowed(grant.subject):
            raise TokenError("invalid_grant", "This person no longer has access.")
        value = {
            "client_id": grant.client_id,
            "scopes": grant.scopes,
            "resource": self.resource,
            "subject": grant.subject,
            "group": group,
        }
        access, refresh = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        self.store.put("access", access, value, ACCESS_LIFETIME, group)
        self.store.put("refresh", refresh, value, REFRESH_LIFETIME, group)
        return OAuthToken(
            access_token=access,
            expires_in=ACCESS_LIFETIME,
            refresh_token=refresh,
            scope=" ".join(grant.scopes) or None,
        )


def _expired() -> Response:
    return _page("This sign-in has expired", "<p>Go back to Claude and start again.</p>", 400)


def _page(title: str, body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(
        '<!DOCTYPE html><html lang="en"><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{title}</title><style>"
        ":root{color-scheme:light dark}body{font:17px/1.5 system-ui,sans-serif;max-width:28rem;margin:15vh auto;padding:0 20px}"
        "h1{font-size:1.6rem}button{font:inherit;font-weight:600;padding:12px 20px;border:0;border-radius:6px;"
        "background:#1a56db;color:#fff;cursor:pointer}b{overflow-wrap:anywhere}"
        f"</style><h1>{title}</h1>{body}</html>",
        status,
        headers={
            "Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
        },
    )
