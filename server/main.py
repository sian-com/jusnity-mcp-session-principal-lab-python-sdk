"""教材用の最小の互換サーバー（Starlette）。127.0.0.1 の演習環境専用・架空データのみ。

  GET    /ready      起動の確認（認証なし）
  GET    /sse        SSE のストリームを開く（セッションができる）
  POST   /messages/  SSE のセッションに JSON-RPC を送る（?session_id=<ID>）
  POST   /mcp        Streamable HTTP（initialize でセッションができる。以後は Mcp-Session-Id ヘッダー）
  DELETE /mcp        Streamable HTTP のセッションを終える
"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

import httpx
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from auth import BearerAuthMiddleware
from tokens import IntrospectionTokenVerifier
from transports import SseServerTransport, StreamableHTTPSessionManager

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

SERVICE = "jusnity-session-principal-lab"
SEED = "session-lab-v1"

_http: dict[str, httpx.AsyncClient] = {}
sse = SseServerTransport("/messages/")
streamable = StreamableHTTPSessionManager()


def verifier_factory() -> IntrospectionTokenVerifier:
    return IntrospectionTokenVerifier(_http["client"])


@asynccontextmanager
async def lifespan(app):
    _http["client"] = httpx.AsyncClient()
    try:
        yield
    finally:
        await _http["client"].aclose()


async def ready(request: Request) -> JSONResponse:
    return JSONResponse({"service": SERVICE, "seed": SEED, "transports": ["sse", "streamable-http"]})


async def sse_endpoint(request: Request):
    return await sse.connect_sse(request)


async def messages_endpoint(request: Request):
    return await sse.handle_post_message(request)


async def streamable_endpoint(request: Request):
    return await streamable.handle_request(request)


app = Starlette(
    routes=[
        Route("/ready", ready, methods=["GET"]),
        Route("/sse", sse_endpoint, methods=["GET"]),
        Route("/messages/", messages_endpoint, methods=["POST"]),
        Route("/mcp", streamable_endpoint, methods=["POST", "DELETE"]),
    ],
    middleware=[Middleware(BearerAuthMiddleware, verifier_factory=verifier_factory)],
    lifespan=lifespan,
)
