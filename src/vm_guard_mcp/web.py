"""Web mode: serves the tools at a URL, to people who sign in with Google."""

import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import uvicorn
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl
from starlette.applications import Starlette

from .google import GoogleLogin
from .server import create_server
from .signin import CALLBACK_PATH, SignIn
from .scanner import Scanner
from .store import Store

log = logging.getLogger("vm_guard_mcp.access")


@dataclass(frozen=True)
class WebConfig:
    url: str  # as people reach it, such as https://guard.example.com
    google_client_id: str
    google_client_secret: str
    allowed_emails: Path
    state_dir: Path
    port: int

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> "WebConfig":
        def required(name: str) -> str:
            if not (value := env.get(name, "").strip()):
                raise ValueError(f"Set {name} to use web mode.")
            return value

        url = required("VM_GUARD_WEB_URL").rstrip("/")
        parts = urlsplit(url)
        local = parts.scheme == "http" and parts.hostname in ("localhost", "127.0.0.1")
        if not parts.hostname or not (parts.scheme == "https" or local) or url != f"{parts.scheme}://{parts.netloc}":
            raise ValueError("VM_GUARD_WEB_URL must look like https://guard.example.com, without a path.")
        port = env.get("VM_GUARD_WEB_PORT") or "8010"
        if not port.isdecimal():
            raise ValueError("VM_GUARD_WEB_PORT must be a number.")
        return cls(
            url=url.lower(),
            google_client_id=required("VM_GUARD_GOOGLE_CLIENT_ID"),
            google_client_secret=required("VM_GUARD_GOOGLE_CLIENT_SECRET"),
            allowed_emails=Path(required("VM_GUARD_ALLOWED_EMAILS_FILE")),
            state_dir=Path(required("VM_GUARD_STATE_DIR")),
            port=int(port),
        )


class AllowedEmails:
    """A file with one email address per line. It is read every time, so edits apply at once."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def read(self) -> set[str]:
        lines = (line.partition("#")[0].strip().casefold() for line in self.path.read_text("utf-8").splitlines())
        return {line for line in lines if line}

    def __contains__(self, email: str) -> bool:
        try:
            return email.strip().casefold() in self.read()
        except (OSError, UnicodeDecodeError) as error:
            log.error("nobody can enter: cannot read %s (%s)", self.path, type(error).__name__)
            return False


def create_app(config: WebConfig, scanner: Scanner, google: GoogleLogin | None = None) -> Starlette:
    allowed = AllowedEmails(config.allowed_emails)
    google = google or GoogleLogin(config.google_client_id, config.google_client_secret, config.url + CALLBACK_PATH)
    signin = SignIn(config.url, google, Store(config.state_dir / "signins.sqlite3"), allowed.__contains__)
    server = create_server(
        scanner,
        auth_server_provider=signin,
        auth=AuthSettings(
            issuer_url=AnyHttpUrl(config.url),
            resource_server_url=AnyHttpUrl(signin.resource),
            validate_token_resource=True,
            client_registration_options=ClientRegistrationOptions(enabled=True),
            revocation_options=RevocationOptions(enabled=True),
        ),
    )
    signin.add_routes(server)
    # Every request stands alone, so restarting the server interrupts nobody.
    return server.streamable_http_app(
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(
            allowed_hosts=[urlsplit(config.url).netloc], allowed_origins=[config.url]
        ),
    )


def run(scanner: Scanner) -> None:
    config = WebConfig.from_env()
    try:
        people = len(AllowedEmails(config.allowed_emails).read())
    except (OSError, UnicodeDecodeError) as error:
        raise ValueError(f"Cannot read the list of allowed emails, {config.allowed_emails}: {error}") from error
    app = create_app(config, scanner)
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    log.addHandler(handler)
    log.setLevel(logging.INFO)
    log.propagate = False
    log.info("serving %s/mcp on port %d to %d allowed email(s)", config.url, config.port, people)
    # Only programs on this machine, such as the tunnel, can connect. Request lines are not logged: they can contain login codes.
    uvicorn.run(app, host="127.0.0.1", port=config.port, log_level="warning", access_log=False)
