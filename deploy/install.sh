#!/usr/bin/env bash
# 把 EchoTeam 服务端部署成一个常驻服务（user 级 systemd，无需 root）。
#
# 用法：
#   deploy/install.sh                          # 用默认端口 8788 与默认路径
#   deploy/install.sh --port 9000              # 换端口
#   deploy/install.sh --web-dir ../EchoTeamClient/dist
#   deploy/install.sh --stop                   # 卸载（停服务 + 删单元，数据保留）
#
# 做四件事：编译 release → 写配置 → 装 systemd 单元 → 启动并自检。
# 幂等：重复执行只会覆盖二进制与单元文件，不会覆盖已有的 token_secret /
# VAPID 密钥（配置里已有就不动），因此不会让用户重新登录或丢掉推送订阅。
set -euo pipefail

PORT=8788
WEB_DIR=""
DATA_ROOT="${ECHOTEAM_DATA_ROOT:-$HOME/.local/share/echoteam}"
UNIT_DIR="$HOME/.config/systemd/user"
UNIT_NAME=echoteam.service
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

while [ $# -gt 0 ]; do
  case "$1" in
    --port) PORT="$2"; shift 2 ;;
    --web-dir) WEB_DIR="$2"; shift 2 ;;
    --data-root) DATA_ROOT="$2"; shift 2 ;;
    --stop)
      systemctl --user disable --now "$UNIT_NAME" 2>/dev/null || true
      rm -f "$UNIT_DIR/$UNIT_NAME"
      systemctl --user daemon-reload
      echo "已停止并移除 $UNIT_NAME（数据仍在 $DATA_ROOT）"
      exit 0
      ;;
    *) echo "未知参数：$1" >&2; exit 1 ;;
  esac
done

# 前端产物缺省取同级仓库的 dist（两个仓库通常并排放）
[ -n "$WEB_DIR" ] || WEB_DIR="$(dirname "$REPO_ROOT")/EchoTeamClient/dist"
if [ ! -f "$WEB_DIR/index.html" ]; then
  echo "警告：$WEB_DIR 里没有 index.html —— 服务端只会提供 API，不托管前端。" >&2
  echo "      先在客户端仓库执行 npm run build，或用 --web-dir 指定别处。" >&2
fi

case "$PORT" in
  ''|*[!0-9]*) echo "端口必须是数字：$PORT" >&2; exit 1 ;;
esac
if ss -ltn 2>/dev/null | grep -q ":$PORT "; then
  echo "警告：端口 $PORT 已被占用，启动会失败。换一个端口：--port 9000" >&2
fi

echo "=== 1. 编译 release ==="
cd "$REPO_ROOT"
cargo build --release -p echoteam-server

echo
echo "=== 2. 写配置 ==="
mkdir -p "$DATA_ROOT/data"
chmod 700 "$DATA_ROOT"
CONFIG="$DATA_ROOT/echoteam.config.json"

if [ -f "$CONFIG" ]; then
  # 已存在就只更新 bind / data_dir / web_dir，保留密钥类字段。
  # 用 python 改 JSON 而不是 sed：sed 改 JSON 迟早会遇到转义问题。
  python3 - "$CONFIG" "$PORT" "$DATA_ROOT" "$WEB_DIR" <<'PY'
import json, sys
path, port, data_root, web_dir = sys.argv[1:5]
cfg = json.load(open(path))
cfg['bind'] = f'0.0.0.0:{port}'
cfg['data_dir'] = f'{data_root}/data'
cfg['web_dir'] = web_dir
json.dump(cfg, open(path, 'w'), ensure_ascii=False, indent=2)
open(path, 'a').write('\n')
print(f'已更新 {path}（保留 token_secret / VAPID 等既有字段）')
PY
else
  sed -e "s#0\.0\.0\.0:8788#0.0.0.0:$PORT#" \
      -e "s#/home/evence/\.local/share/echoteam/data#$DATA_ROOT/data#" \
      -e "s#/home/evence/code_file/gitlab/echo-tech/EchoTeamClient/dist#$WEB_DIR#" \
      "$REPO_ROOT/deploy/echoteam.config.example.json" > "$CONFIG"
  # 模板里的 _comment 只是给人看的，运行时会因未知字段报错，删掉它
  python3 - "$CONFIG" <<'PY'
import json, sys
path = sys.argv[1]
cfg = json.load(open(path))
cfg.pop('_comment', None)
json.dump(cfg, open(path, 'w'), ensure_ascii=False, indent=2)
open(path, 'a').write('\n')
PY
  echo "已创建 $CONFIG"
fi
chmod 600 "$CONFIG"

echo
echo "=== 3. 装 systemd 单元 ==="
mkdir -p "$UNIT_DIR"
sed -e "s#/home/evence/code_file/gitlab/echo-tech/EchoTeamServer#$REPO_ROOT#" \
    -e "s#ECHOTEAM_CONFIG=/home/evence/\.local/share/echoteam/echoteam.config.json#ECHOTEAM_CONFIG=$CONFIG#" \
    -e "s#WorkingDirectory=/home/evence/\.local/share/echoteam#WorkingDirectory=$DATA_ROOT#" \
    "$REPO_ROOT/deploy/echoteam.service" > "$UNIT_DIR/$UNIT_NAME"
systemctl --user daemon-reload
systemctl --user enable "$UNIT_NAME"

echo
echo "=== 4. 启动并自检 ==="
systemctl --user restart "$UNIT_NAME"
sleep 3
if ! systemctl --user is-active --quiet "$UNIT_NAME"; then
  echo "启动失败，日志：" >&2
  systemctl --user status "$UNIT_NAME" --no-pager -n 30 >&2 || true
  exit 1
fi

HEALTH="http://127.0.0.1:$PORT/api/health"
if curl -sf -m 5 "$HEALTH" > /dev/null; then
  echo "健康检查通过：$HEALTH"
else
  echo "服务在跑但健康检查失败：$HEALTH" >&2
  exit 1
fi

# 局域网地址：客户端要用它，直接打出来省得自己查
LAN=$(ip -4 addr show scope global 2>/dev/null \
      | grep -oP 'inet \K[\d.]+' | grep -v '^172\.1[6-9]\.\|^172\.2[0-9]\.\|^172\.3[01]\.' | head -1)
echo
echo "完成。"
echo "  本机：    http://127.0.0.1:$PORT/"
[ -n "$LAN" ] && echo "  局域网：  http://$LAN:$PORT/"
echo "  数据目录：$DATA_ROOT"
echo "  日志：    journalctl --user -u $UNIT_NAME -f"
echo "  卸载：    $0 --stop"
echo
echo "提醒：默认管理员是 admin / admin123（首次初始化时写入），"
echo "      这是开发默认值，对外提供服务前请先在设置里改掉。"
