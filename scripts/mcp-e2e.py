#!/usr/bin/env python3
"""端到端：agent-module-echo-team 连真实 Team 服务端，六个工具全跑一遍。

前提：另有一个 Team 实例在 8799（临时数据目录、开了 demo agent）。
本脚本负责：起 MCP 子进程 → 走完身份/频道/成员/历史/发消息/等事件，
并用 HTTP 侧（管理员身份）制造一条 @echo 的消息，验证事件真的能推过来。
"""

import json
import os
import subprocess
import sys
import urllib.request

BASE = "http://127.0.0.1:8799"
WS = "ws://127.0.0.1:8799/ws/agent"
BIN = sys.argv[1] if len(sys.argv) > 1 else "./target/debug/agent-module-echo-team"
TOKEN = open("/tmp/et-e2e/data/agent-token.txt").read().strip()

failures = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        failures.append(name)


def http(path, method="GET", body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        BASE + path,
        data=data,
        method=method,
        headers={
            "Content-Type": "application/json",
            **({"Authorization": f"Bearer {token}"} if token else {}),
        },
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        raw = resp.read()
        return json.loads(raw) if raw else None


# ── 起 MCP ──
env = dict(os.environ)
env["ECHOTEAM_AGENT_TOKEN"] = TOKEN
env["ECHOTEAM_URL"] = WS
env["ECHOTEAM_LOG"] = "info"
env["ECHOTEAM_WAIT_SECS"] = "5"

proc = subprocess.Popen(
    [BIN], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    text=True, bufsize=1, env=env,
)
next_id = 0


def send(method, params=None, notify=False):
    global next_id
    msg = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        msg["params"] = params
    if not notify:
        next_id += 1
        msg["id"] = next_id
    proc.stdin.write(json.dumps(msg) + "\n")
    proc.stdin.flush()


def recv():
    line = proc.stdout.readline()
    return json.loads(line) if line else None


def call(name, **arguments):
    send("tools/call", {"name": name, "arguments": arguments})
    resp = recv() or {}
    result = resp.get("result", {})
    text = "".join(c.get("text", "") for c in result.get("content", []))
    return result.get("isError") is True, text


send("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                    "clientInfo": {"name": "e2e", "version": "0"}})
recv()
send("notifications/initialized", {}, notify=True)

# 等 MCP 内部的 WS 连上 + 注册（后台任务，最多等 8 秒）
import time

whoami = None
for _ in range(16):
    is_error, text = call("team_whoami")
    if not is_error:
        whoami = text
        break
    time.sleep(0.5)

check("team_whoami 成功（连接就绪）", whoami is not None, "一直连不上")
if whoami:
    check("身份是 demo agent echo", "@echo" in whoami, whoami[:200])
    print("--- whoami ---")
    print(whoami.strip())

# ② 频道
is_error, channels = call("team_list_channels")
check("team_list_channels 成功", not is_error, channels[:200])
channel_id = None
for line in channels.splitlines():
    if "（chn" in line:
        channel_id = line.split("（")[1].split("）")[0]
        break
check("拿到频道 id", channel_id is not None, channels[:300])
print("--- channels ---")
print(channels.strip())

# ③ 成员（要能看到 admin 与 echo 的 username，否则 @ 不出来）
is_error, members = call("team_list_members", channel_id=channel_id)
check("team_list_members 成功", not is_error, members[:200])
check("成员里有 admin", "@admin" in members, members[:300])
check("成员里有 echo 自己", "@echo" in members, members[:300])
check("标出了 Agent 身份", "Agent" in members, members[:300])
print("--- members ---")
print(members.strip())

# ④ 发消息（Agent 身份）
is_error, sent = call("team_send_message", channel_id=channel_id,
                      text="[mcp e2e] 我是通过 MCP 工具发的")
check("team_send_message 成功", not is_error, sent)

# 用 HTTP 侧确认它真落库了
admin = http("/api/auth/login", "POST", {"username": "admin", "password": "admin123"})
admin_token = admin["token"]
msgs = http(f"/api/channels/{channel_id}/messages?limit=20", token=admin_token)
items = msgs["messages"] if isinstance(msgs, dict) else msgs
found = any("[mcp e2e]" in json.dumps(m, ensure_ascii=False) for m in items)
check("消息真的落库了（HTTP 侧可见）", found, str(items)[:300])

# ⑤ 历史（要能读回刚发的那条，且把 sender_id 换成了 @echo）
is_error, history = call("team_read_messages", channel_id=channel_id, limit=10)
check("team_read_messages 成功", not is_error, history[:200])
check("历史里能看到刚发的消息", "[mcp e2e]" in history, history[:400])
check("发送者渲染成了 @echo", "@echo" in history, history[:400])

# ⑥ 事件：管理员 @echo，MCP 应该推来一个 task
http(f"/api/channels/{channel_id}/messages", "POST",
     {"text": "@echo 你好，这是端到端测试，请回一句"}, token=admin_token)

is_error, event = call("team_wait_events", timeout_secs=10)
check("team_wait_events 成功", not is_error, event[:200])
check("收到了任务", "收到任务" in event, event[:400])
check("任务里带指令", "@echo" in event or "端到端" in event, event[:400])
print("--- event ---")
print(event.strip()[:1200])

proc.stdin.close()
try:
    proc.wait(timeout=5)
except subprocess.TimeoutExpired:
    proc.kill()
err = proc.stderr.read()
if err.strip():
    print("--- stderr（末尾）---")
    print("\n".join(err.strip().splitlines()[-8:]))

print()
if failures:
    print(f"{len(failures)} 项失败: {failures}")
    sys.exit(1)
print("全部通过")
