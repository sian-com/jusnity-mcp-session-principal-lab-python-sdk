"""教材用の模擬の認可サーバー（127.0.0.1 の演習環境専用）。

利用者・クライアント・発行者（issuer）はすべて架空。パスワードとクライアントの秘密は
デモ用の固定値だが、アクセストークン・リフレッシュトークン・認可コードは発行ごとに
乱数で作る（固定のトークンは無い）。

エンドポイント（いずれも簡略化した模擬。実在の製品の API ではない）：
  POST /authorize   模擬ログイン（JSON: realm, username, password, client_id）→ 認可コード
  POST /token       grant_type=authorization_code / refresh_token（フォーム形式）
                    応答の項目は簡略化して token（アクセストークン）・refresh_token・expires_in
  POST /introspect  トークンの状態（RFC 7662 の形。資源サーバーの資格情報が要る）
  POST /revoke      トークンの取り消し
  GET  /ready       起動の確認
"""
from __future__ import annotations

import base64
import json
import secrets
import time
from dataclasses import dataclass, field
from urllib.parse import parse_qs

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

SERVICE = "jusnity-session-principal-authz"
SEED = "session-lab-v1"
TOKEN_TTL = 900
CODE_TTL = 120

# 発行者（issuer）。subject（sub）は発行者ごとにだけ一意（別の発行者で同じ値があり得る）
ISSUERS = {
    "staff": "https://id.example.com/realms/staff",
    "partner": "https://id.example.com/realms/partner",
}

# 架空の利用者。partner の guest は、別の発行者の検証用アカウントで、偶然 alice と同じ sub の値を持つ
USERS = {
    ("staff", "alice"): {"password": "alice-demo-pass", "sub": "u-1001", "name": "山田 花子（架空）"},
    ("staff", "bob"): {"password": "bob-demo-pass", "sub": "u-1002", "name": "佐藤 次郎（架空）"},
    ("partner", "guest"): {"password": "guest-demo-pass", "sub": "u-1001", "name": "協力会社 検証用（架空）"},
}

# OAuth クライアント。lab-shared-client は、多数の利用者が通る共有のクライアント（ホスト型の画面・中継の想定）
CLIENTS = {
    "lab-shared-client": "shared-client-demo-secret",
    "lab-cli-client": "cli-client-demo-secret",
}

# イントロスペクションを呼べる資源サーバー
RESOURCE_SERVERS = {"lab-resource-server": "introspect-demo-secret"}


@dataclass
class AuthorizationCode:
    code: str
    client_id: str
    issuer: str
    scopes: list[str]
    expires_at: float
    subject: str | None = None


@dataclass
class BearerTokenRecord:
    token: str
    client_id: str
    issuer: str
    scopes: list[str]
    expires_at: int
    subject: str | None = None


@dataclass
class RefreshTokenRecord:
    token: str
    client_id: str
    issuer: str
    scopes: list[str]


@dataclass
class Store:
    codes: dict[str, AuthorizationCode] = field(default_factory=dict)
    bearer: dict[str, BearerTokenRecord] = field(default_factory=dict)
    refresh: dict[str, RefreshTokenRecord] = field(default_factory=dict)


store = Store()


def oauth_error(error: str, status: int = 400, description: str | None = None) -> JSONResponse:
    body = {"error": error}
    if description:
        body["error_description"] = description
    return JSONResponse(body, status_code=status, headers={"Cache-Control": "no-store"})


async def read_form(request: Request) -> dict[str, str]:
    raw = (await request.body()).decode("utf-8", "replace")
    if request.headers.get("content-type", "").startswith("application/json"):
        try:
            data = json.loads(raw or "{}")
        except ValueError:
            return {}
        return {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}
    return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}


def basic_credentials(request: Request) -> tuple[str, str] | None:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("basic "):
        return None
    try:
        user, _, pw = base64.b64decode(auth[6:]).decode("utf-8").partition(":")
    except (ValueError, UnicodeDecodeError):
        return None
    return user, pw


def authenticate_client(request: Request, form: dict[str, str]) -> str | None:
    client_id, secret = basic_credentials(request) or (form.get("client_id", ""), form.get("client_secret", ""))
    expected = CLIENTS.get(client_id)
    if expected is None or not secrets.compare_digest(expected, secret):
        return None
    return client_id


def issue_tokens(client_id: str, issuer: str, scopes: list[str], subject: str | None) -> dict:
    now = int(time.time())
    bearer = BearerTokenRecord(
        token="at_" + secrets.token_urlsafe(32),
        client_id=client_id,
        issuer=issuer,
        scopes=scopes,
        expires_at=now + TOKEN_TTL,
        subject=subject,
    )
    refresh = RefreshTokenRecord(
        token="rt_" + secrets.token_urlsafe(32),
        client_id=client_id,
        issuer=issuer,
        scopes=scopes,
    )
    store.bearer[bearer.token] = bearer
    store.refresh[refresh.token] = refresh
    return {
        "token": bearer.token,
        "token_type": "Bearer",
        "expires_in": TOKEN_TTL,
        "refresh_token": refresh.token,
        "scope": " ".join(scopes),
    }


async def authorize(request: Request) -> JSONResponse:
    """模擬ログイン：利用者を確かめ、クライアントに渡す認可コードを返す（画面と転送は省いた）。"""
    form = await read_form(request)
    realm = form.get("realm", "staff")
    user = USERS.get((realm, form.get("username", "")))
    if realm not in ISSUERS or user is None or not secrets.compare_digest(user["password"], form.get("password", "")):
        return oauth_error("access_denied", 401, "unknown user or wrong password")
    if form.get("client_id") not in CLIENTS:
        return oauth_error("invalid_client", 401)
    code = AuthorizationCode(
        code="ac_" + secrets.token_urlsafe(24),
        client_id=form["client_id"],
        issuer=ISSUERS[realm],
        scopes=["lab.tools"],
        expires_at=time.time() + CODE_TTL,
        subject=user["sub"],
    )
    store.codes[code.code] = code
    return JSONResponse({"code": code.code}, headers={"Cache-Control": "no-store"})


async def exchange_authorization_code(client_id: str, form: dict[str, str]) -> JSONResponse:
    code = store.codes.pop(form.get("code", ""), None)
    if code is None or code.client_id != client_id or code.expires_at < time.time():
        return oauth_error("invalid_grant")
    tokens = issue_tokens(client_id, code.issuer, code.scopes, code.subject)
    return JSONResponse(tokens, headers={"Cache-Control": "no-store"})


async def exchange_refresh_token(client_id: str, form: dict[str, str]) -> JSONResponse:
    # リフレッシュトークンは1回だけ使える（使ったら新しいものに置き換える）
    old = store.refresh.pop(form.get("refresh_token", ""), None)
    if old is None or old.client_id != client_id:
        return oauth_error("invalid_grant")
    tokens = issue_tokens(client_id, old.issuer, old.scopes, None)
    return JSONResponse(tokens, headers={"Cache-Control": "no-store"})


async def token(request: Request) -> JSONResponse:
    form = await read_form(request)
    client_id = authenticate_client(request, form)
    if client_id is None:
        return oauth_error("invalid_client", 401)
    grant = form.get("grant_type")
    if grant == "authorization_code":
        return await exchange_authorization_code(client_id, form)
    if grant == "refresh_token":
        return await exchange_refresh_token(client_id, form)
    return oauth_error("unsupported_grant_type")


async def introspect(request: Request) -> JSONResponse:
    form = await read_form(request)
    rs_id, rs_secret = basic_credentials(request) or (form.get("client_id", ""), form.get("client_secret", ""))
    expected = RESOURCE_SERVERS.get(rs_id)
    if expected is None or not secrets.compare_digest(expected, rs_secret):
        return oauth_error("invalid_client", 401)
    rec = store.bearer.get(form.get("token", ""))
    if rec is None or rec.expires_at < time.time():
        return JSONResponse({"active": False}, headers={"Cache-Control": "no-store"})
    body = {
        "active": True,
        "client_id": rec.client_id,
        "scope": " ".join(rec.scopes),
        "token_type": "Bearer",
        "exp": rec.expires_at,
        "iss": rec.issuer,
    }
    if rec.subject is not None:
        body["sub"] = rec.subject  # RFC 7662 の subject
    return JSONResponse(body, headers={"Cache-Control": "no-store"})


async def revoke(request: Request) -> JSONResponse:
    form = await read_form(request)
    client_id = authenticate_client(request, form)
    if client_id is None:
        return oauth_error("invalid_client", 401)
    tok = form.get("token", "")
    rec = store.bearer.get(tok)
    if rec is not None and rec.client_id == client_id:
        store.bearer.pop(tok, None)
    rrec = store.refresh.get(tok)
    if rrec is not None and rrec.client_id == client_id:
        store.refresh.pop(tok, None)
    return JSONResponse({}, headers={"Cache-Control": "no-store"})


async def ready(request: Request) -> JSONResponse:
    return JSONResponse({"service": SERVICE, "seed": SEED})


app = Starlette(
    routes=[
        Route("/authorize", authorize, methods=["POST"]),
        Route("/token", token, methods=["POST"]),
        Route("/introspect", introspect, methods=["POST"]),
        Route("/revoke", revoke, methods=["POST"]),
        Route("/ready", ready, methods=["GET"]),
    ]
)
