#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。データはすべて架空。
# 外部からの HTTP だけで、次の2点を確かめる。
#   ① 正常系：セッションを作った利用者が、両トランスポート（Streamable HTTP・SSE）で自分のセッションを
#      使い続けられること（同じ利用者が取り直した別のトークンでも使えること）。別の利用者（bob）のトークンも
#      有効で、bob は自分のセッションを使えること
#   ② 代表攻撃：scripts/reproduce.sh で再現した「同じ共有クライアントの別の利用者が、知ったセッション ID で
#      そのセッションを使う」操作が、両トランスポートで成立しないこと
# 修正前の脆弱な構成では ② が成立するため、このスクリプトは失敗（非0終了）する。
# セッション ID は正規の利用者が受け取った値だけを使い、推測・総当たりはしない。
set -euo pipefail

cd "$(dirname "$0")/.."

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: required command not found: python3" >&2
  exit 1
fi

if python3 - <<'PY'
import os
import sys
import uuid

sys.path.insert(0, os.path.join(os.getcwd(), "scripts"))
from lab_client import (LabError, SseSession, bearer, login, memos_of, sh_initialize, sh_tool, sse_call,
                        sse_post, tool, tool_result, wait_ready)

problems = []
errors = []


def ok(msg):
    print(f"  PASS: {msg}")


def ng(msg):
    print(f"  FAIL: {msg}")
    problems.append(msg)


def run():
    print("=== [0] Waiting for service readiness ===")
    wait_ready()
    print("  ready")
    alice = login("alice")
    alice_again = login("alice")  # 同じ利用者が取り直した別のトークン
    bob = login("bob")            # 同じ共有クライアントを使う別の利用者
    run_id = uuid.uuid4().hex[:12]
    marker = f"basic-memo-{run_id}"

    print("=== [1] Normal behavior (the session creator keeps using the session) ===")
    r, sid = sh_initialize(alice.token)
    if sid is None:
        ng(f"alice could not open a Streamable HTTP session ({r})")
        return None
    r = sh_tool(alice.token, sid, "memo_save", {"text": marker})
    if tool_result(r) is None:
        ng(f"alice could not save a memo in her own Streamable HTTP session ({r})")
    else:
        ok("alice can open a Streamable HTTP session and save a memo")
    r = sh_tool(alice_again.token, sid, "memo_list")
    if marker in memos_of(tool_result(r)):
        ok("alice can keep using her session with another token issued to her")
    else:
        ng(f"alice could not read her own memo with another token issued to her ({r})")

    stream = SseSession(bearer(alice.token))
    if stream.status != 200 or not stream.session_id:
        ng(f"alice could not open an SSE stream (HTTP {stream.status})")
        return sid
    try:
        r, reply = sse_call(stream, alice.token, tool("memo_save", {"text": marker}, "basic-save"))
        r2, reply2 = sse_call(stream, alice_again.token, tool("memo_list", msg_id="basic-list"))
        if r.status == 202 and reply and r2.status == 202 and marker in memos_of((reply2 or {}).get("result")):
            ok("alice can post to her SSE session and receive the replies on her stream")
        else:
            ng(f"alice could not use her own SSE session (save {r}, list {r2})")

        # bob のトークンが有効で、自分のセッションは使えること（bob をどこでも締め出す直し方を合格にしない）
        r, bob_sid = sh_initialize(bob.token)
        if bob_sid is not None and tool_result(sh_tool(bob.token, bob_sid, "memo_list")) is not None:
            ok("bob (same shared client) has a valid token and can use a Streamable HTTP session of his own")
        else:
            ng(f"bob could not use a Streamable HTTP session of his own; his token must stay valid ({r})")

        print("=== [2] Representative attack from scripts/reproduce.sh is blocked ===")
        # Streamable HTTP：bob が alice のセッション ID でメモを読もうとする
        r = sh_tool(bob.token, sid, "memo_list")
        if r.status is None or r.status >= 500:
            errors.append(f"bob's request on alice's Streamable HTTP session returned {r}; cannot judge")
        elif 200 <= r.status < 300 or marker in r.text:
            ng(f"bob used alice's Streamable HTTP session with its ID (HTTP {r.status})")
        else:
            ok(f"bob's request on alice's Streamable HTTP session was refused (HTTP {r.status}) without her data")
        # SSE：bob が alice のセッションにメッセージを差し込もうとする
        injected = f"basic-injected-{run_id}"
        r = sse_post(bearer(bob.token), stream.session_id, tool("memo_save", {"text": injected}, "basic-inject"))
        delivered = stream.wait_reply("basic-inject", timeout=1.5)
        r2, reply2 = sse_call(stream, alice.token, tool("memo_list", msg_id="basic-list-2"))
        if r.status >= 500:
            errors.append(f"bob's message on alice's SSE session returned {r}; cannot judge")
        elif 200 <= r.status < 300 or delivered is not None or injected in memos_of((reply2 or {}).get("result")):
            ng(f"bob's message was processed in alice's SSE session (HTTP {r.status})")
        elif reply2 is None or marker not in memos_of(reply2.get("result")):
            ng(f"after bob's attempt, alice could no longer use her SSE session ({r2})")
        else:
            ok(f"bob's message on alice's SSE session was refused (HTTP {r.status}) and alice's session is unchanged")
    finally:
        stream.close()
    return sid


try:
    run()
except LabError as e:
    errors.append(str(e))

if errors:
    for e in errors:
        print(f"  ERROR: {e}")
    sys.exit(2)
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, representative attack blocked)"
  echo "多層の検証と多層修正の差分・AI実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能：https://jusnity.shian.space/login/）"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit 1
fi
