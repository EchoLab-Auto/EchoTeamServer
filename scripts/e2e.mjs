#!/usr/bin/env node
/**
 * 端到端验证：登录 → 引导数据 → WS 订阅 → 发消息 → Agent 流式回包。
 *
 * 依赖服务端与示例 Agent 都已启动：
 *   ./target/debug/echoteam-server &
 *   ./target/debug/echoteam-agent-demo &
 *   node scripts/e2e.mjs
 *
 * 退出码 0 表示全链路通过；失败会打印实际收到的帧，便于定位是协议还是实现问题。
 */
const BASE = process.env.ECHOTEAM_BASE ?? 'http://127.0.0.1:8787';
const USER = process.env.ECHOTEAM_USER ?? 'admin';
const PASS = process.env.ECHOTEAM_PASS ?? 'admin123';

let failures = 0;
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ` — ${detail}` : ''}`);
  if (!ok) failures += 1;
};

async function api(path, { method = 'GET', token, body } = {}) {
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: {
      ...(body ? { 'content-type': 'application/json' } : {}),
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`${path} ${res.status}: ${JSON.stringify(json)}`);
  return json;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function main() {
  // 1. 健康检查
  const health = await api('/api/health');
  check('health', health.ok === true, `protocol=${health.protocol_version}`);

  // 2. 登录
  const login = await api('/api/auth/login', {
    method: 'POST',
    body: { username: USER, password: PASS },
  });
  check('login 返回令牌', typeof login.token === 'string' && login.token.length > 20);
  const token = login.token;

  // 3. 错误密码必须 401
  const badRes = await fetch(`${BASE}/api/auth/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username: USER, password: 'wrong' }),
  });
  check('错误密码被拒', badRes.status === 401, `status=${badRes.status}`);

  // 4. 引导数据
  const boot = await api('/api/bootstrap', { token });
  check('bootstrap 有工作区', !!boot.workspace?.id, boot.workspace?.name);
  check('bootstrap 有公开频道', boot.channels.some((c) => c.kind === 'public'));
  const agent = boot.members.find((m) => m.kind === 'agent');
  check('成员表里有 Agent', !!agent, agent?.username);
  const channel = boot.channels.find((c) => c.kind === 'public');

  // 5. Agent 在线检查（示例 Agent 应先启动）
  const agents = await api('/api/agents', { token });
  const echoAgent = agents.find((a) => a.member.username === 'echo');
  check('echo Agent 在线', echoAgent?.online === true, `active_tasks=${echoAgent?.active_tasks}`);

  // 6. WS 全链路
  const frames = [];
  const ws = new WebSocket(`${BASE.replace('http', 'ws')}/ws?token=${token}`);
  const waiters = [];
  ws.addEventListener('message', (ev) => {
    const frame = JSON.parse(ev.data);
    frames.push(frame);
    for (const w of waiters.splice(0)) w(frame);
  });
  const nextFrame = (predicate, timeoutMs = 15000) =>
    new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('等待帧超时')), timeoutMs);
      const tryMatch = (frame) => {
        if (predicate(frame)) {
          clearTimeout(timer);
          resolve(frame);
        } else {
          waiters.push(tryMatch);
        }
      };
      // 先扫已收帧
      const hit = frames.find(predicate);
      if (hit) {
        clearTimeout(timer);
        resolve(hit);
        return;
      }
      waiters.push(tryMatch);
    });

  await new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve, { once: true });
    ws.addEventListener('error', reject, { once: true });
  });

  const hello = await nextFrame((f) => f.type === 'hello');
  check('WS hello', hello.me?.username === USER, `protocol=${hello.server?.protocol_version}`);
  const snapshot = await nextFrame((f) => f.type === 'snapshot');
  check('WS snapshot', snapshot.channels.length > 0, `channels=${snapshot.channels.length}`);

  ws.send(JSON.stringify({ type: 'subscribe', channel_ids: [channel.id] }));
  const history = await nextFrame((f) => f.type === 'history' && f.channel_id === channel.id);
  check('订阅补发历史', Array.isArray(history.messages), `messages=${history.messages.length}`);

  // 7. 发一条 @echo 的消息
  const marker = `e2e-${Date.now()}`;
  ws.send(
    JSON.stringify({
      type: 'send',
      channel_id: channel.id,
      text: `@echo 请复述 ${marker}`,
      client_msg_id: marker,
    }),
  );
  const ack = await nextFrame((f) => f.type === 'ack' && f.client_msg_id === marker);
  check('发送回执 ack', typeof ack.message_id === 'string');

  const mine = await nextFrame(
    (f) => f.type === 'message_created' && f.message.id === ack.message_id,
  );
  check('自己消息被广播', mine.message.sender_id === boot.me.id, `seq=${mine.message.seq}`);
  check(
    '@提及被解析',
    mine.message.meta.mentions.includes(echoAgent.member.id),
    JSON.stringify(mine.message.meta.mentions),
  );

  // 8. Agent 流式消息
  const agentMsg = await nextFrame(
    (f) => f.type === 'message_created' && f.message.sender_id === echoAgent.member.id,
    20000,
  );
  check('Agent 消息创建', agentMsg.message.state === 'streaming');
  check('Agent 消息回溯到触发消息', agentMsg.message.reply_to === ack.message_id);
  check(
    'Agent 消息带 run 溯源',
    agentMsg.message.meta.agent_run?.agent_id === echoAgent.member.id,
  );

  const deltas = [];
  const collectDelta = (f) => {
    if (f.type === 'block_delta' && f.message_id === agentMsg.message.id) {
      deltas.push(f);
    }
    waiters.push(collectDelta);
  };
  waiters.push(collectDelta);

  const finished = await nextFrame(
    (f) =>
      f.type === 'message_state_changed' &&
      f.message_id === agentMsg.message.id &&
      f.state === 'final',
    25000,
  );
  check('Agent 消息收尾为 final', finished.state === 'final');
  check('收到流式增量', deltas.length > 3, `deltas=${deltas.length}`);

  await sleep(300);
  const finalMessages = await api(`/api/channels/${channel.id}/messages?limit=10`, { token });
  const stored = finalMessages.messages.find((m) => m.id === agentMsg.message.id);
  check('落库消息存在', !!stored);
  check(
    '正文流式拼接正确',
    stored?.blocks?.[0]?.type === 'text' && stored.blocks[0].text.includes(marker),
    stored?.blocks?.[0]?.text?.slice(0, 60),
  );
  check(
    '推理块存在',
    stored?.blocks?.some((b) => b.type === 'reasoning' && b.text.length > 0),
  );
  const tool = stored?.blocks?.find((b) => b.type === 'tool');
  check('工具调用块状态 succeeded', tool?.status === 'succeeded', tool?.output);
  check('消息状态 final', stored?.state === 'final');

  // 9. 权限：未鉴权请求被拒
  const anon = await fetch(`${BASE}/api/bootstrap`);
  check('未鉴权被拒', anon.status === 401, `status=${anon.status}`);

  // 10. 创建频道
  const created = await api('/api/channels', {
    method: 'POST',
    token,
    body: { name: `e2e-${Date.now()}`, topic: '端到端测试' },
  });
  check('创建频道', created.kind === 'public' && created.member_ids.length >= 2);

  ws.close();
  console.log(failures === 0 ? '\n全部通过' : `\n${failures} 项失败`);
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error('E2E 异常:', e);
  process.exit(2);
});
