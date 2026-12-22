"""Asks Google who a person is."""

import base64
import json
import time
from typing import Any
from urllib.parse import urlencode

import httpx2

AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
ISSUERS = ("https://accounts.google.com", "accounts.google.com")


class GoogleError(Exception):
    """Google did not confirm who the person is."""


class GoogleLogin:
    def __init__(
        self, client_id: str, client_secret: str, callback_url: str, transport: httpx2.AsyncBaseTransport | None = None
    ) -> None:
        self.client_id = client_id
        self._client_secret = client_secret
        self.callback_url = callback_url
        self._transport = transport  # replaced in tests

    def login_url(self, state: str, nonce: str, code_challenge: str) -> str:
        return f"{AUTHORIZE_URL}?" + urlencode(
            {
                "client_id": self.client_id,
                "redirect_uri": self.callback_url,
                "response_type": "code",
                "scope": "openid email",
                "state": state,
                "nonce": nonce,
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
                "prompt": "select_account",
            }
        )

    async def email(self, code: str, code_verifier: str, nonce: str) -> str:
        """The verified email address of the person Google sent back with `code`."""
        try:
            async with httpx2.AsyncClient(transport=self._transport, timeout=15) as http:
                response = await http.post(
                    TOKEN_URL,
                    data={
                        "grant_type": "authorization_code",
                        "code": code,
                        "client_id": self.client_id,
                        "client_secret": self._client_secret,
                        "redirect_uri": self.callback_url,
                        "code_verifier": code_verifier,
                    },
                )
        except httpx2.HTTPError as error:
            raise GoogleError(f"could not reach Google ({type(error).__name__})") from error
        if response.status_code != 200:
            raise GoogleError(f"Google refused the login code (HTTP {response.status_code})")
        try:
            return self._verified_email(_claims(response.json()["id_token"]), nonce)
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            raise GoogleError("Google sent an unexpected reply") from error

    def _verified_email(self, claims: dict[str, Any], nonce: str) -> str:
        # The signature isn't checked: the token came straight from Google over HTTPS, for which
        # OpenID Connect Core 3.1.3.7 allows this. Never use this on a token from a browser.
        if claims["iss"] not in ISSUERS or claims["aud"] != self.client_id:
            raise GoogleError("the login was issued for another app")
        if claims["exp"] < time.time() or claims["nonce"] != nonce:
            raise GoogleError("the login has expired or was already used")
        if claims.get("email_verified") is not True:
            raise GoogleError("the email address is not verified")
        return claims["email"].strip().casefold()


def _claims(id_token: str) -> dict[str, Any]:
    payload = id_token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
