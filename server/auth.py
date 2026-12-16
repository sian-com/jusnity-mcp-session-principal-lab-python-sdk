"""要求ごとのベアラートークン認証（ASGI ミドルウェア）。

検証に通った要求は scope["user"] に AuthenticatedUser を入れる。通らなければ 401 を返す。
/ready だけは認証なしで答える。
"""
from __future__ import annotations

from dataclasses import dataclass

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from tokens import AccessToken

PUBLIC_PATHS = {"/ready"}


@dataclass(frozen=True)
class AuthenticatedUser:
    token_info: AccessToken

    @property
    def is_authenticated(self) -> bool:
        return True

    @property
    def display_name(self) -> str:
        return self.token_info.client_id


def unauthorized(description: str) -> JSONResponse:
    return JSONResponse(
        {"error": "invalid_token", "error_description": description},
        status_code=401,
        headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
    )


class BearerAuthMiddleware:
    def __init__(self, app: ASGIApp, verifier_factory) -> None:
        self.app = app
        self.verifier_factory = verifier_factory

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("path") in PUBLIC_PATHS:
            await self.app(scope, receive, send)
            return
        header = ""
        for k, v in scope.get("headers", []):
            if k == b"authorization":
                header = v.decode("latin-1")
                break
        scheme, _, token = header.partition(" ")
        token = token.strip()
        if scheme.lower() != "bearer" or not token:
            await unauthorized("missing bearer token")(scope, receive, send)
            return
        verified = await self.verifier_factory().verify_token(token)
        if verified is None:
            await unauthorized("token is not active")(scope, receive, send)
            return
        scope["user"] = AuthenticatedUser(verified)
        await self.app(scope, receive, send)
