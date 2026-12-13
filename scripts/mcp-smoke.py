#!/usr/bin/env python3
"""agent-module-echo-team 的 stdio 协议冒烟测试。

不做完整 MCP 客户端：只按行发 JSON-RPC，验证三件事——
1. 握手能过（宿主 5 秒超时内必须返回）；
2. tools/list 不依赖网络（Team 没起也应有 6 个工具）；
3. tools/call 在未连接时给出人话，而不是超时或协议错误。
"""

import json
import os
import subprocess
import sys

BIN = sys.argv[1] if len(sys.argv) > 1 else "./target/debug/agent-module-echo-team"
# 指向一个关着的端口：验证"连不上也不崩、工具照常可列"
env = dict(os.environ)
env["ECHOTEAM_AGENT_TOKEN"] = "atk_smoke_test"
env["ECHOTEAM_URL"] = "ws://127.0.0.1:9/ws/agent"
env["ECHOTEAM_LOG"] = "warn"

proc = subprocess.Popen(
    [BIN],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
    bufsize=1,
    env=env,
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
    return None if notify else next_id


def recv():
    line = proc.stdout.readline()
    if not line:
        return None
    return json.loads(line)


failures = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        failures.append(name)


# ① initialize
send(
    "initialize",
    {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "smoke", "version": "0"},
    },
)
resp = recv()
check("initialize 有 result", resp is not None and "result" in resp, str(resp))
info = (resp or {}).get("result", {})
check("serverInfo.name = agent-module-echo-team",
      info.get("serverInfo", {}).get("name") == "agent-module-echo-team",
      str(info.get("serverInfo")))
check("声明 tools 能力", "tools" in info.get("capabilities", {}), str(info.get("capabilities")))

send("notifications/initialized", {}, notify=True)

# ② tools/list
send("tools/list", {})
resp = recv()
tools = (resp or {}).get("result", {}).get("tools", [])
names = sorted(t["name"] for t in tools)
expected = sorted(
    [
        "team_list_channels",
        "team_list_members",
        "team_read_messages",
        "team_send_message",
        "team_wait_events",
        "team_whoami",
    ]
)
check(f"6 个工具（实际 {len(tools)}）", names == expected, str(names))
check(
    "每个工具都有 inputSchema 对象",
    all(isinstance(t.get("inputSchema"), dict) for t in tools),
    "有工具缺 schema",
)

# ③ 未连接时调 team_whoami：必须是工具错误（isError），且带人话
send("tools/call", {"name": "team_whoami", "arguments": {}})
resp = recv()
result = (resp or {}).get("result", {})
text = "".join(c.get("text", "") for c in result.get("content", []))
check("team_whoami 返回 isError=true", result.get("isError") is True, str(result))
check("错误里说了「还没连上」", "连上" in text or "连接" in text, text)

# ④ 未知工具名：走协议错误，且消息里列出可用工具
send("tools/call", {"name": "no_such_tool", "arguments": {}})
resp = recv()
check("未知工具返回 error", resp is not None and "error" in resp, str(resp))
check(
    "协议错误里列出可用工具",
    "team_whoami" in json.dumps(resp or {}, ensure_ascii=False),
    str(resp),
)

# ⑤ 进程还活着（没因为连不上就退出）
check("进程未退出", proc.poll() is None, f"exit={proc.poll()}")

proc.stdin.close()
try:
    proc.wait(timeout=5)
except subprocess.TimeoutExpired:
    proc.kill()
err = proc.stderr.read()
if err.strip():
    print("--- stderr ---")
    print(err.strip()[:2000])

print()
if failures:
    print(f"{len(failures)} 项失败: {failures}")
    sys.exit(1)
print("全部通过")
