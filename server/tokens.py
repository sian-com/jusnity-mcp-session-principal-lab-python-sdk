"""ベアラートークンの検証（認可サーバーのイントロスペクションに問い合わせる）。"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field

import httpx

INTROSPECT_URL = os.environ.get("INTROSPECT_URL", "http://authz:8000/introspect")
RESOURCE_ID = os.environ.get("RESOURCE_SERVER_ID", "lab-resource-server")
RESOURCE_SECRET = os.environ.get("RESOURCE_SERVER_SECRET", "introspect-demo-secret")


@dataclass(frozen=True)
class AccessToken:
    """検証済みのトークンの中身。subject と claims は任意（検証器が埋めなければ None）。"""

    token: str
    client_id: str
    scopes: list[str] = field(default_factory=list)
    expires_at: int | None = None
    subject: str | None = None  # トークンの sub（利用者）。発行者（iss）ごとにだけ一意
    claims: dict | None = None  # そのほかのクレーム（iss など）


class IntrospectionTokenVerifier:
    """不透明なトークンを、認可サーバーの /introspect で確かめる。"""

    def __init__(self, client: httpx.AsyncClient) -> None:
        self._client = client

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            resp = await self._client.post(
                INTROSPECT_URL,
                data={"token": token},
                auth=(RESOURCE_ID, RESOURCE_SECRET),
                timeout=5.0,
            )
        except httpx.HTTPError:
            return None
        if resp.status_code != 200:
            return None
        data = resp.json()
        if not isinstance(data, dict) or not data.get("active"):
            return None
        exp = data.get("exp")
        if isinstance(exp, int) and exp < time.time():
            return None
        return AccessToken(
            token=token,
            client_id=str(data.get("client_id", "")),
            scopes=str(data.get("scope", "")).split(),
            expires_at=exp if isinstance(exp, int) else None,
        )
