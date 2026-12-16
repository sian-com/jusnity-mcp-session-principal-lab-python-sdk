"""2つの HTTP トランスポート（教材用に自作した最小の互換実装）。

- SSE：GET /sse でイベントストリームを開くとセッションができ、最初のイベント endpoint で
  POST 先（/messages/?session_id=<ID>）を知らせる。POST の応答（JSON-RPC の結果）はストリームに届く。
- Streamable HTTP：POST /mcp の initialize でセッションができ、応答ヘッダー Mcp-Session-Id で ID を返す。
  以後の要求はそのヘッダーでセッションを指定し、結果はその要求の応答で返る。DELETE で終える。
"""
from __future__ import annotations

import asyncio
import json
import logging
from uuid import UUID, uuid4

from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse

from rpc import SessionState, dispatch, error

logger = logging.getLogger("lab.transports")

SESSION_HEADER = "mcp-session-id"


class SseServerTransport:
    def __init__(self, endpoint: str) -> None:
        self._endpoint = endpoint
        self._read_stream_writers: dict[str, asyncio.Queue] = {}
        self._states: dict[str, SessionState] = {}

    async def connect_sse(self, request: Request) -> Response:
        session_id = uuid4().hex
        outbox: asyncio.Queue = asyncio.Queue()
        self._read_stream_writers[session_id] = outbox
        self._states[session_id] = SessionState(session_id)
        endpoint = f"{self._endpoint}?session_id={session_id}"
        logger.info("sse session opened")

        async def events():
            yield f"event: endpoint\ndata: {endpoint}\n\n"
            while not await request.is_disconnected():
                try:
                    message = await asyncio.wait_for(outbox.get(), timeout=0.5)
                except asyncio.TimeoutError:
                    continue
                yield f"event: message\ndata: {json.dumps(message, ensure_ascii=False)}\n\n"

        return StreamingResponse(
            events(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
        )

    async def handle_post_message(self, request: Request) -> Response:
        session_id = request.query_params.get("session_id")
        if session_id is None:
            return Response("session_id is required", status_code=400)
        try:
            UUID(hex=session_id)
        except ValueError:
            return Response("Invalid session ID", status_code=400)

        outbox = self._read_stream_writers.get(session_id)
        if outbox is None:
            return Response("Could not find session", status_code=404)

        try:
            message = json.loads(await request.body())
        except ValueError:
            return Response("Could not parse message", status_code=400)

        reply = dispatch(self._states[session_id], request.user, message)
        if reply is not None:
            await outbox.put(reply)
        return Response("Accepted", status_code=202)


def session_not_found() -> JSONResponse:
    return JSONResponse(error("server-error", -32600, "Session not found"), status_code=404)


class StreamableHTTPSessionManager:
    def __init__(self) -> None:
        self._server_instances: dict[str, SessionState] = {}

    async def handle_request(self, request: Request) -> Response:
        if request.method == "DELETE":
            return await self._handle_delete(request)

        session_id = request.headers.get(SESSION_HEADER)
        try:
            message = json.loads(await request.body())
        except ValueError:
            return JSONResponse(error(None, -32700, "Parse error"), status_code=400)

        if session_id is None:
            if isinstance(message, dict) and message.get("method") == "initialize":
                return self._create_session(request, message)
            return JSONResponse(error("server-error", -32600, "Bad Request: Missing session ID"), status_code=400)

        state = self._server_instances.get(session_id)
        if state is None:
            return session_not_found()

        reply = dispatch(state, request.user, message)
        if reply is None:
            return Response(status_code=202, headers={"Mcp-Session-Id": session_id})
        return JSONResponse(reply, headers={"Mcp-Session-Id": session_id})

    def _create_session(self, request: Request, message: dict) -> Response:
        session_id = uuid4().hex
        state = SessionState(session_id)
        self._server_instances[session_id] = state
        logger.info("streamable http session created")
        reply = dispatch(state, request.user, message)
        return JSONResponse(reply, headers={"Mcp-Session-Id": session_id})

    async def _handle_delete(self, request: Request) -> Response:
        session_id = request.headers.get(SESSION_HEADER)
        if session_id is None:
            return JSONResponse(error("server-error", -32600, "Bad Request: Missing session ID"), status_code=400)
        if session_id not in self._server_instances:
            return session_not_found()
        self._server_instances.pop(session_id, None)
        logger.info("streamable http session terminated")
        return Response(status_code=200)
