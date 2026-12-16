"""セッションの状態と、JSON-RPC のメソッド・道具（tools）。

道具はセッションの中のメモだけを扱う教材用の最小構成（架空データのみ）。
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

PROTOCOL_VERSION = "2025-03-26"
SERVER_INFO = {"name": "jusnity-session-lab", "version": "1.0.0"}
MAX_MEMO = 500

TOOLS = [
    {
        "name": "memo_save",
        "description": "このセッションのメモに1件追加する（架空データ専用）",
        "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]},
    },
    {
        "name": "memo_list",
        "description": "このセッションのメモを返す",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "whoami",
        "description": "この要求を送った主体として、サーバーが認識している値を返す",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


@dataclass
class SessionState:
    session_id: str
    created_at: float = field(default_factory=time.time)
    memos: list[str] = field(default_factory=list)


def error(msg_id, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def result(msg_id, value) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "result": value}


def text_content(text: str) -> dict:
    return {"content": [{"type": "text", "text": text}], "isError": False}


def call_tool(state: SessionState, user, name: str, args: dict) -> dict:
    if name == "memo_save":
        text = args.get("text")
        if not isinstance(text, str) or not text or len(text) > MAX_MEMO:
            return {"content": [{"type": "text", "text": "text must be 1-500 characters"}], "isError": True}
        state.memos.append(text)
        return text_content(f"saved ({len(state.memos)} memo(s) in this session)")
    if name == "memo_list":
        return {**text_content("\n".join(state.memos)), "memos": list(state.memos)}
    if name == "whoami":
        tok = user.token_info
        view = {
            "client_id": tok.client_id,
            "subject": tok.subject,
            "issuer": (tok.claims or {}).get("iss"),
        }
        return {**text_content(str(view)), "principal": view}
    return {"content": [{"type": "text", "text": f"unknown tool: {name}"}], "isError": True}


def dispatch(state: SessionState, user, msg) -> dict | None:
    """1件の JSON-RPC メッセージを処理する。通知（id なし）には None を返す。"""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        return error(None, -32600, "Invalid Request")
    msg_id = msg.get("id")
    method = msg["method"]
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
    if "id" not in msg:
        return None
    if method == "initialize":
        return result(msg_id, {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": SERVER_INFO,
        })
    if method == "ping":
        return result(msg_id, {})
    if method == "tools/list":
        return result(msg_id, {"tools": TOOLS})
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        if not isinstance(name, str):
            return error(msg_id, -32602, "Invalid params")
        return result(msg_id, call_tool(state, user, name, args))
    return error(msg_id, -32601, "Method not found")
