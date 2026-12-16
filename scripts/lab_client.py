"""演習スクリプト共通の HTTP クライアント（Python 標準ライブラリのみ。127.0.0.1 の演習環境専用）。

トークンは毎回この演習環境の模擬の認可サーバーから取り直す（固定のトークンは使わない）。
セッション ID は、サーバーが返した値だけを使う（推測・総当たりはしない）。
"""
from __future__ import annotations

import base64
import http.client
import json
import os
import queue
import socket
import threading
import time
import urllib.parse
import uuid

HOST = "127.0.0.1"
PORT = int(os.environ.get("LAB_PORT", "27220"))
AUTH_PORT = int(os.environ.get("LAB_AUTH_PORT", "27221"))
SERVICE = "jusnity-session-principal-lab"
AUTH_SERVICE = "jusnity-session-principal-authz"
SEED = "session-lab-v1"

# 架空の利用者（realm, username, password）。guest は別の発行者で、alice と同じ sub の値を持つ検証用アカウント
ACCOUNTS = {
    "alice": ("staff", "alice", "alice-demo-pass"),
    "bob": ("staff", "bob", "bob-demo-pass"),
    "guest": ("partner", "guest", "guest-demo-pass"),
}
# 架空の OAuth クライアント。shared は多数の利用者が通る共有のクライアント
CLIENTS = {
    "shared": ("lab-shared-client", "shared-client-demo-secret"),
    "cli": ("lab-cli-client", "cli-client-demo-secret"),
}
RESOURCE = ("lab-resource-server", "introspect-demo-secret")


class LabError(Exception):
    """接続できない・前提の操作（ログインなど）ができないなど、判定の前に止まったことを表す。"""


class Resp:
    def __init__(self, status: int, headers: dict[str, str], body: bytes) -> None:
        self.status = status
        self.headers = headers
        self.body = body

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def json(self):
        try:
            return json.loads(self.body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None

    def signature(self) -> tuple:
        """応答の見た目（状態コード・Content-Type・本文）。未知のセッションへの応答と比べるのに使う。"""
        return (self.status, self.headers.get("content-type", ""), self.body)

    def __repr__(self) -> str:
        return f"HTTP {self.status} {self.text[:160]!r}"


def request(port: int, method: str, path: str, headers: dict | None = None, body: bytes | None = None,
            timeout: float = 8.0) -> Resp:
    conn = http.client.HTTPConnection(HOST, port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        r = conn.getresponse()
        data = r.read()
        return Resp(r.status, {k.lower(): v for k, v in r.getheaders()}, data)
    except (OSError, http.client.HTTPException) as e:
        raise LabError(f"{method} {HOST}:{port}{path}: connection error: {e}") from e
    finally:
        conn.close()


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _ready_state(port: int, service: str) -> str:
    try:
        r = request(port, "GET", "/ready", timeout=2)
    except LabError:
        return "down"
    d = r.json()
    if r.status != 200 or not isinstance(d, dict) or d.get("service") != service:
        return "other"
    return "ready" if d.get("seed") == SEED else "waiting"


def wait_ready(timeout: float = 60.0) -> None:
    deadline = time.time() + timeout
    last = {}
    while time.time() < deadline:
        last = {"server": _ready_state(PORT, SERVICE), "authz": _ready_state(AUTH_PORT, AUTH_SERVICE)}
        if "other" in last.values():
            raise LabError(
                f"127.0.0.1:{PORT} or 127.0.0.1:{AUTH_PORT} answered, but it is not this lab's service "
                f"(another service on the port?) {last}. Set LAB_PORT / LAB_AUTH_PORT or stop the other service."
            )
        if all(v == "ready" for v in last.values()):
            return
        time.sleep(1)
    raise LabError(f"lab services did not become ready {last}. Run 'docker compose up -d --build' first.")


# ---- 模擬の認可サーバー -------------------------------------------------------------

class Login:
    def __init__(self, account: str, client: str, token: str, refresh_token: str) -> None:
        self.account = account
        self.client = client
        self.token = token
        self.refresh_token = refresh_token

    def __repr__(self) -> str:  # トークンの値は表示しない
        return f"<Login {self.account} via {CLIENTS[self.client][0]}>"


def _form(data: dict) -> tuple[bytes, dict]:
    return urllib.parse.urlencode(data).encode(), {"Content-Type": "application/x-www-form-urlencoded"}


def login(account: str, client: str = "shared") -> Login:
    realm, username, password = ACCOUNTS[account]
    client_id, client_secret = CLIENTS[client]
    payload = json.dumps({"realm": realm, "username": username, "password": password, "client_id": client_id}).encode()
    r = request(AUTH_PORT, "POST", "/authorize", {"Content-Type": "application/json"}, payload)
    code = (r.json() or {}).get("code") if r.status == 200 else None
    if not code:
        raise LabError(f"login of {account} via {client_id} failed at /authorize: HTTP {r.status}")
    body, headers = _form({"grant_type": "authorization_code", "code": code,
                           "client_id": client_id, "client_secret": client_secret})
    r = request(AUTH_PORT, "POST", "/token", headers, body)
    d = r.json() or {}
    if r.status != 200 or not d.get("token") or not d.get("refresh_token"):
        raise LabError(f"login of {account} via {client_id} failed at /token: HTTP {r.status}")
    return Login(account, client, d["token"], d["refresh_token"])


def refresh_raw(refresh_token: str, client: str) -> Resp:
    client_id, client_secret = CLIENTS[client]
    body, headers = _form({"grant_type": "refresh_token", "refresh_token": refresh_token,
                           "client_id": client_id, "client_secret": client_secret})
    return request(AUTH_PORT, "POST", "/token", headers, body)


def refresh(lg: Login) -> Login:
    r = refresh_raw(lg.refresh_token, lg.client)
    d = r.json() or {}
    if r.status != 200 or not d.get("token") or not d.get("refresh_token"):
        raise LabError(f"refresh of {lg} failed: HTTP {r.status}")
    return Login(lg.account, lg.client, d["token"], d["refresh_token"])


def introspect(token: str) -> dict:
    body, headers = _form({"token": token})
    cred = base64.b64encode(f"{RESOURCE[0]}:{RESOURCE[1]}".encode()).decode()
    headers["Authorization"] = f"Basic {cred}"
    r = request(AUTH_PORT, "POST", "/introspect", headers, body)
    d = r.json()
    if r.status != 200 or not isinstance(d, dict):
        raise LabError(f"introspection failed: HTTP {r.status}")
    return d


def revoke(lg: Login, token: str) -> None:
    client_id, client_secret = CLIENTS[lg.client]
    body, headers = _form({"token": token, "client_id": client_id, "client_secret": client_secret})
    r = request(AUTH_PORT, "POST", "/revoke", headers, body)
    if r.status != 200:
        raise LabError(f"revocation failed: HTTP {r.status}")


# ---- Streamable HTTP ----------------------------------------------------------------

def rpc(method: str, params: dict | None = None, msg_id=None) -> dict:
    msg = {"jsonrpc": "2.0", "method": method, "id": msg_id if msg_id is not None else uuid.uuid4().hex[:8]}
    if params is not None:
        msg["params"] = params
    return msg


def tool(name: str, args: dict | None = None, msg_id=None) -> dict:
    return rpc("tools/call", {"name": name, "arguments": args or {}}, msg_id)


INIT_PARAMS = {"protocolVersion": "2025-03-26", "capabilities": {},
               "clientInfo": {"name": "jusnity-lab-script", "version": "1.0"}}


def sh_post(headers: dict, message: dict, session_id: str | None = None) -> Resp:
    h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", **headers}
    if session_id is not None:
        h["Mcp-Session-Id"] = session_id
    return request(PORT, "POST", "/mcp", h, json.dumps(message).encode())


def sh_initialize(token: str) -> tuple[Resp, str | None]:
    r = sh_post(bearer(token), rpc("initialize", INIT_PARAMS))
    sid = r.headers.get("mcp-session-id") if r.status == 200 else None
    return r, sid


def sh_tool(token: str, session_id: str, name: str, args: dict | None = None) -> Resp:
    return sh_post(bearer(token), tool(name, args), session_id)


def sh_delete(headers: dict, session_id: str) -> Resp:
    return request(PORT, "DELETE", "/mcp", {**headers, "Mcp-Session-Id": session_id})


def tool_result(r: Resp) -> dict | None:
    d = r.json()
    if r.status == 200 and isinstance(d, dict) and isinstance(d.get("result"), dict):
        return d["result"]
    return None


def memos_of(result: dict | None) -> list[str]:
    if not isinstance(result, dict):
        return []
    memos = result.get("memos")
    return [m for m in memos if isinstance(m, str)] if isinstance(memos, list) else []


# ---- SSE ------------------------------------------------------------------------------

def sse_post(headers: dict, session_id: str, message: dict) -> Resp:
    path = "/messages/?" + urllib.parse.urlencode({"session_id": session_id})
    return request(PORT, "POST", path, {"Content-Type": "application/json", **headers}, json.dumps(message).encode())


class SseSession:
    """GET /sse のストリームを開いて読み続ける。endpoint イベントからセッション ID を取る。"""

    def __init__(self, headers: dict, timeout: float = 5.0) -> None:
        self.events: "queue.Queue[tuple[str, str] | None]" = queue.Queue()
        self.messages: list[dict] = []
        self.session_id: str | None = None
        self._conn = http.client.HTTPConnection(HOST, PORT, timeout=30)
        try:
            self._conn.request("GET", "/sse", headers={"Accept": "text/event-stream", **headers})
            self._sock = self._conn.sock
            self._resp = self._conn.getresponse()
        except (OSError, http.client.HTTPException) as e:
            raise LabError(f"GET /sse: connection error: {e}") from e
        self.status = self._resp.status
        if self.status != 200:
            self.body = self._resp.read()
            self._conn.close()
            return
        self.body = b""
        threading.Thread(target=self._reader, daemon=True).start()
        ev = self._next(timeout)
        if ev and ev[0] == "endpoint":
            q = urllib.parse.parse_qs(urllib.parse.urlparse(ev[1]).query)
            self.session_id = (q.get("session_id") or [None])[0]

    def _reader(self) -> None:
        event, data = None, []
        try:
            while True:
                line = self._resp.readline()
                if not line:
                    break
                line = line.decode("utf-8", "replace").rstrip("\r\n")
                if line == "":
                    if data:
                        self.events.put((event or "message", "\n".join(data)))
                    event, data = None, []
                elif line.startswith(":"):
                    continue
                elif line.startswith("event:"):
                    event = line[6:].strip()
                elif line.startswith("data:"):
                    data.append(line[5:].lstrip())
        except Exception:  # noqa: BLE001  閉じたストリームの読み取り中の例外（接続の切断）は終わりとして扱う
            pass
        self.events.put(None)

    def _next(self, timeout: float):
        try:
            return self.events.get(timeout=timeout)
        except queue.Empty:
            return None

    def _drain(self, timeout: float) -> None:
        ev = self._next(timeout)
        while ev is not None:
            if ev[0] == "message":
                try:
                    self.messages.append(json.loads(ev[1]))
                except ValueError:
                    pass
            ev = self._next(0.01)

    def wait_reply(self, msg_id, timeout: float = 5.0) -> dict | None:
        deadline = time.time() + timeout
        while True:
            for m in self.messages:
                if isinstance(m, dict) and m.get("id") == msg_id:
                    return m
            left = deadline - time.time()
            if left <= 0:
                return None
            self._drain(min(left, 0.25))

    def received_ids(self, settle: float = 1.0) -> set:
        self._drain(settle)
        return {m.get("id") for m in self.messages if isinstance(m, dict)}

    def close(self) -> None:
        try:
            if self._sock is not None:
                self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._conn.close()


def sse_call(owner: SseSession, token: str, message: dict, timeout: float = 5.0) -> tuple[Resp, dict | None]:
    """owner のセッションに token で送り、owner のストリームに届いた返事を待つ。"""
    r = sse_post(bearer(token), owner.session_id, message)
    reply = owner.wait_reply(message["id"], timeout) if 200 <= r.status < 300 else None
    return r, reply


def unknown_session_id() -> str:
    """どのセッションにも当たらない ID（乱数で新しく作る。既存の ID の推測ではない）。"""
    return uuid.uuid4().hex
