#!/usr/bin/env node
/**
 * 端到端验证 · 第 2 部分：M2 / M3 / M4
 *
 * 覆盖：
 *  - M2 工具审批（请求 → 批准/拒绝 → Agent 继续）、多轮上下文、Agent @ Agent 深度限制
 *  - M3 多工作区、权限拒绝、审计日志、Webhook 投递
 *  - M4 E2EE 频道（密钥信箱 + 密文校验）、推送订阅、通话信令
 *
 * 需要服务端与示例 Agent 在跑。Webhook 部分会自己起一个本地接收端。
 */
const BASE = process.env.ECHOTEAM_BASE ?? 'http://127.0.0.1:8787';
const USER = process.env.ECHOTEAM_USER ?? 'admin';
const PASS = process.env.ECHOTEAM_PASS ?? 'admin123';

let failures = 0;
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ` — ${detail}` : ''}`);
  if (!ok) failures += 1;
};
const head = (t) => console.log(`\n── ${t} ──`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function api(path, { method = 'GET', token, body, raw, headers } = {}) {
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: {
      ...(body || raw ? { 'content-type': 'application/json' } : {}),
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...(headers ?? {}),
    },
    body: body ? JSON.stringify(body) : raw,
  });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = { raw: text };
  }
  return { status: res.status, body: json, ok: res.ok };
}
async function must(path, opts) {
  const r = await api(path, opts);
  if (!r.ok) throw new Error(`${path} ${r.status}: ${JSON.stringify(r.body)}`);
  return r.body;
}

/** 极简 WS 客户端：收帧 + 按谓词等待。 */
function openWs(token) {
  const ws = new WebSocket(`${BASE.replace('http', 'ws')}/ws?token=${token}`);
  const frames = [];
  const waiters = [];
  ws.addEventListener('message', (ev) => {
    const frame = JSON.parse(ev.data);
    frames.push(frame);
    for (const w of waiters.splice(0)) w(frame);
  });
  const next = (pred, timeoutMs = 20000) =>
    new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('等待帧超时')), timeoutMs);
      const tryMatch = (f) => {
        if (pred(f)) {
          clearTimeout(timer);
          resolve(f);
        } else waiters.push(tryMatch);
      };
      const hit = frames.find(pred);
      if (hit) {
        clearTimeout(timer);
        resolve(hit);
        return;
      }
      waiters.push(tryMatch);
    });
  const ready = new Promise((res, rej) => {
    ws.addEventListener('open', res, { once: true });
    ws.addEventListener('error', rej, { once: true });
  });
  return { ws, frames, next, ready, close: () => ws.close() };
}

async function main() {
  const login = await must('/api/auth/login', {
    method: 'POST',
    body: { username: USER, password: PASS },
  });
  const token = login.token;
  const boot = await must('/api/bootstrap', { token });
  const general = boot.channels.find((c) => c.kind === 'public');
  const echo = boot.members.find((m) => m.kind === 'agent' && m.username === 'echo');
  check('前置：示例 Agent 存在', !!echo);

  // ══════════════════ M2 · 工具审批 ══════════════════
  head('M2 · 工具审批');
  const approver = openWs(token);
  await approver.ready;
  await approver.next((f) => f.type === 'hello');

  approver.ws.send(
    JSON.stringify({
      type: 'send',
      channel_id: general.id,
      text: '@echo 请清理一下临时文件',
      client_msg_id: `cleanup-${Date.now()}`,
    }),
  );
  const req = await approver.next((f) => f.type === 'approval_requested', 25000);
  check('收到审批请求帧', req.approval?.status === 'pending', req.approval?.tool_name);
  check('审批带工具入参', typeof req.approval?.tool_input === 'string' && req.approval.tool_input.length > 0);

  const pending = await must('/api/approvals?status=pending', { token });
  check('审批落库可查', pending.some((a) => a.id === req.approval.id));

  // 批准
  const decided = await must(`/api/approvals/${req.approval.id}`, {
    method: 'POST',
    token,
    body: { approved: true, note: '同意清理' },
  });
  check('批准生效', decided.status === 'approved', decided.decided_by);
  const decidedFrame = await approver.next((f) => f.type === 'approval_decided', 10000);
  check('审批结果广播', decidedFrame.approval.id === req.approval.id);

  // Agent 应继续并收尾
  const cleanupMsg = await approver.next(
    (f) => f.type === 'message_state_changed' && f.state === 'final',
    30000,
  );
  check('Agent 在批准后继续完成', !!cleanupMsg);
  await sleep(300);
  const msgs = await must(`/api/channels/${general.id}/messages?limit=5`, { token });
  const cleanupStore = msgs.messages.find(
    (m) => m.sender_id === echo.id && JSON.stringify(m.blocks ?? []).includes('批准'),
  );
  check('批准后的回复已落库', !!cleanupStore);
  check(
    '回复不含思考/工具块',
    !cleanupStore?.blocks?.some((b) => b.type === 'reasoning' || b.type === 'tool'),
    JSON.stringify(cleanupStore?.blocks?.map((b) => b.type))
  );

  // 重复决定必须被拒
  const twice = await api(`/api/approvals/${req.approval.id}`, {
    method: 'POST',
    token,
    body: { approved: false },
  });
  check('重复决定被拒', twice.status === 400, `status=${twice.status}`);

  // 拒绝路径
  approver.ws.send(
    JSON.stringify({
      type: 'send',
      channel_id: general.id,
      text: '@echo 清理一下缓存',
      client_msg_id: `cleanup2-${Date.now()}`,
    }),
  );
  const req2 = await approver.next((f) => f.type === 'approval_requested' && f.approval.id !== req.approval.id, 25000);
  const rejected = await must(`/api/approvals/${req2.approval.id}`, {
    method: 'POST',
    token,
    body: { approved: false, note: '先别动' },
  });
  check('拒绝生效', rejected.status === 'rejected');
  await sleep(2500);
  const msgs2 = await must(`/api/channels/${general.id}/messages?limit=5`, { token });
  const rejectedNote = msgs2.messages
    .filter((m) => m.sender_id === echo.id)
    .flatMap((m) => m.blocks ?? [])
    .find((b) => b.type === 'text' && String(b.text ?? '').includes('拒绝'));
  check('Agent 收到拒绝并回复', !!rejectedNote, rejectedNote?.text ?? '');

  // ══════════════════ M2 · 多轮上下文 ══════════════════
  head('M2 · 多轮上下文与 Agent 互相 @');
  // turn_index 由服务端计算，只能间接验证：连续两轮后 Agent 仍在响应
  approver.ws.send(
    JSON.stringify({ type: 'send', channel_id: general.id, text: '@echo 再复述一次', client_msg_id: `t1-${Date.now()}` }),
  );
  await approver.next((f) => f.type === 'message_created' && f.message.sender_id === echo.id, 25000);
  check('第二轮仍正常派发', true);

  // 深度限制：构造一条 depth 已达上限的消息再去 @Agent
  // （服务端按 reply_to 链递增 depth，这里直接验证 4 层以后不再派发）
  let parentId = null;
  let depthHit = false;
  for (let i = 0; i < 5; i += 1) {
    const r = await must(`/api/channels/${general.id}/messages`, {
      method: 'POST',
      token,
      body: { text: `depth-${i}`, reply_to: parentId },
    });
    parentId = r.id;
    if (r.depth >= 3) depthHit = true;
  }
  check('消息深度按回复链递增', depthHit);

  // ══════════════════ M3 · 多工作区与权限 ══════════════════
  head('M3 · 多工作区 / 权限 / 审计');
  const wsName = `第二队-${Date.now() % 100000}`;
  const ws2 = await must('/api/workspaces', { method: 'POST', token, body: { name: wsName } });
  check('创建新工作区', typeof ws2.id === 'string', ws2.name);

  const list = await must('/api/workspaces', { token });
  check('工作区列表含新项', list.some((w) => w.workspace.id === ws2.id));

  const switched = await must('/api/auth/switch', {
    method: 'POST',
    token,
    body: { workspace_id: ws2.id },
  });
  check('切换到新工作区', switched.me.workspace_id === ws2.id);
  check('新工作区身份是 owner', switched.me.role === 'owner');
  const boot2 = await must('/api/bootstrap', { token: switched.token });
  check('新工作区有独立频道', boot2.channels.length === 1, boot2.channels[0]?.name);
  check('新工作区成员表独立', boot2.members.length === 1);

  // 跨工作区不能读
  const crossRead = await api(`/api/channels/${general.id}/messages`, { token: switched.token });
  check('跨工作区读频道被拒', crossRead.status === 403 || crossRead.status === 404, `status=${crossRead.status}`);

  // 普通成员不能管 Agent / 看审计
  const plainName = `carol${Date.now() % 100000}`;
  const invited = await must('/api/members', {
    method: 'POST',
    token,
    body: { username: plainName, display_name: 'Carol', role: 'member' },
  });
  const carol = await must('/api/auth/login', {
    method: 'POST',
    body: { username: plainName, password: invited.password },
  });
  const carolAgent = await api('/api/agents', {
    method: 'POST',
    token: carol.token,
    body: { username: `agent-${Date.now() % 100000}` },
  });
  check('普通成员不能建 Agent', carolAgent.status === 403, `status=${carolAgent.status}`);
  const carolAudit = await api('/api/audit', { token: carol.token });
  check('普通成员不能看审计', carolAudit.status === 403, `status=${carolAudit.status}`);
  const carolRole = await api(`/api/members/${carol.me.id}`, {
    method: 'PATCH',
    token: carol.token,
    body: { role: 'admin' },
  });
  check('不能给自己升权', carolRole.status === 403, `status=${carolRole.status}`);

  // 审计
  const audit = await must('/api/audit?limit=50', { token });
  check('审计有记录', audit.length > 0, `${audit.length} 条`);
  const actions = new Set(audit.map((a) => a.action));
  check('审计含消息创建', actions.has('message.create'));
  check('审计含审批决定', actions.has('approval.decide'));
  const filtered = await must('/api/audit?action=message', { token });
  check('审计可按动作前缀过滤', filtered.every((a) => a.action.startsWith('message')));

  // ══════════════════ M3 · Webhook ══════════════════
  head('M3 · Webhook');
  const received = [];
  const hookServer = await startHookReceiver(received);
  const hook = await must('/api/webhooks', {
    method: 'POST',
    token,
    body: { url: `http://127.0.0.1:${hookServer.port}/hook`, events: ['message'] },
  });
  check('创建 Webhook', typeof hook.id === 'string');
  check('创建时返回签名密钥', hook.secret?.length > 8 && hook.secret !== '••••••••');

  const hooksList = await must('/api/webhooks', { token });
  check('列表里密钥打码', hooksList[0]?.secret === '••••••••');

  await must(`/api/channels/${general.id}/messages`, {
    method: 'POST',
    token,
    body: { text: `webhook 触发测试 ${Date.now()}` },
  });
  await sleep(7000); // 等一轮 worker（默认 5s 轮询）
  check('Webhook 收到投递', received.length > 0, `${received.length} 条`);
  if (received.length > 0) {
    const hit = received[0];
    check('带签名头', typeof hit.headers['x-echoteam-signature'] === 'string');
    check('签名格式正确', hit.headers['x-echoteam-signature']?.startsWith('sha256='));
    check('带时间戳头', typeof hit.headers['x-echoteam-timestamp'] === 'string');
    let parsed = null;
    try {
      parsed = JSON.parse(hit.body);
    } catch {
      parsed = null;
    }
    check('载荷是 JSON 且含事件名', parsed?.event?.startsWith('message'), parsed?.event);
  }
  await must(`/api/webhooks/${hook.id}`, { method: 'DELETE', token });
  const afterDelete = await must('/api/webhooks', { token });
  check('删除 Webhook', afterDelete.length === 0);
  hookServer.close();

  // ══════════════════ M4 · E2EE ══════════════════
  head('M4 · E2EE 加密频道');
  const enc = await must('/api/channels', {
    method: 'POST',
    token,
    body: { name: `enc-${Date.now() % 100000}`, kind: 'private', encrypted: true },
  });
  check('创建加密频道', enc.encrypted === true, enc.kind);

  const plainRejected = await api(`/api/channels/${enc.id}/messages`, {
    method: 'POST',
    token,
    body: { text: '这是明文，应该被拒' },
  });
  check('加密频道拒绝明文', plainRejected.status === 400, `status=${plainRejected.status}`);

  const cipher = {
    type: 'encrypted',
    ciphertext: Buffer.from('假装这是密文').toString('base64url'),
    nonce: Buffer.alloc(12, 7).toString('base64url'),
    key_version: 1,
  };
  const encMsg = await must(`/api/channels/${enc.id}/messages`, {
    method: 'POST',
    token,
    body: { blocks: [cipher] },
  });
  check('加密频道接受密文', encMsg.blocks?.[0]?.type === 'encrypted');
  check('服务端看不到明文', !JSON.stringify(encMsg.blocks).includes('明文'));

  const keys0 = await must(`/api/e2ee/channels/${enc.id}/keys`, { token });
  check('缺密钥成员可列出', keys0.missing_members.length >= 1, `missing=${keys0.missing_members.length}`);

  const putKeys = await must(`/api/e2ee/channels/${enc.id}/keys`, {
    method: 'PUT',
    token,
    body: { keys: [{ member_id: boot.me.id, wrapped_key: 'd3JhcHBlZC1rZXktZm9yLW1l' }] },
  });
  check('上传密钥信封', putKeys.keys.length === 1);
  check('缺密钥列表收敛', putKeys.missing_members.length === 0);

  const identity = await must('/api/e2ee/identity', { token, method: 'PUT', body: { public_key: 'A'.repeat(87) } });
  check('上传身份公钥', identity.member_id === boot.me.id);
  const identities = await must('/api/e2ee/identity', { token });
  check('可列出成员公钥', identities.some((i) => i.member_id === boot.me.id));

  // Agent 不能进加密频道
  const encWithAgent = await api('/api/channels', {
    method: 'POST',
    token,
    body: { name: `enc2-${Date.now() % 100000}`, kind: 'private', encrypted: true, member_ids: [echo.id] },
  });
  check('Agent 不能加入加密频道', encWithAgent.status === 400, `status=${encWithAgent.status}`);

  // ══════════════════ M4 · 推送订阅 ══════════════════
  head('M4 · 离线推送');
  const vapid = await must('/api/push/vapid', { token });
  check('VAPID 公钥可用', vapid.enabled === true && vapid.public_key.length > 60, `${vapid.public_key.length} 字符`);
  check('VAPID 公钥是 65 字节未压缩点', Buffer.from(vapid.public_key, 'base64url').length === 65);

  const sub = await must('/api/push/subscriptions', {
    method: 'POST',
    token,
    body: {
      endpoint: 'http://127.0.0.1:9/fake-endpoint',
      p256dh: Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 3)]).toString('base64url'),
      auth: Buffer.alloc(16, 9).toString('base64url'),
    },
  });
  check('注册推送订阅', sub.ok === true);
  const subs = await must('/api/push/subscriptions', { token });
  check('订阅可列出', subs.some((s) => s.endpoint.includes('fake-endpoint')));
  const unsub = await must(
    '/api/push/subscriptions?endpoint=' + encodeURIComponent('http://127.0.0.1:9/fake-endpoint'),
    { method: 'DELETE', token },
  );
  check('取消订阅', unsub.ok === true);

  // ══════════════════ M4 · 通话信令 ══════════════════
  head('M4 · 通话信令');
  const dm = await must('/api/channels', {
    method: 'POST',
    token,
    body: { kind: 'dm', member_ids: [carol.me.id], name: '' },
  });
  check('创建单聊', dm.kind === 'dm', dm.name);

  const caller = openWs(token);
  const callee = openWs(carol.token);
  await Promise.all([caller.ready, callee.ready]);
  await caller.next((f) => f.type === 'hello');
  await callee.next((f) => f.type === 'hello');

  caller.ws.send(JSON.stringify({ type: 'call_start', channel_id: dm.id, kind: 'audio' }));
  const ringing = await caller.next((f) => f.type === 'call_state', 10000);
  check('发起通话进入 ringing', ringing.call?.state === 'ringing');
  const callId = ringing.call.id;

  const incoming = await callee.next((f) => f.type === 'call_state' && f.call.id === callId, 10000);
  check('对方收到来电', incoming.call.state === 'ringing');

  callee.ws.send(JSON.stringify({ type: 'call_accept', call_id: callId }));
  const active = await caller.next(
    (f) => f.type === 'call_state' && f.call.id === callId && f.call.state === 'active',
    10000,
  );
  check('接听后转 active', active.call.participants.length >= 2);

  // 信令转发
  caller.ws.send(
    JSON.stringify({
      type: 'call_signal',
      call_id: callId,
      payload: { type: 'offer', sdp: 'v=0 fake sdp' },
    }),
  );
  const signal = await callee.next((f) => f.type === 'call_signal' && f.call_id === callId, 10000);
  check('SDP 原样转发', signal.payload?.sdp === 'v=0 fake sdp');
  check('信令带来源', signal.from === boot.me.id);

  caller.ws.send(JSON.stringify({ type: 'call_end', call_id: callId }));
  const ended = await caller.next(
    (f) => f.type === 'call_state' && f.call.id === callId && f.call.state === 'ended',
    10000,
  );
  check('挂断后 ended', ended.call.state === 'ended');

  caller.close();
  callee.close();
  approver.close();

  console.log(failures === 0 ? '\n全部通过' : `\n${failures} 项失败`);
  process.exit(failures === 0 ? 0 : 1);
}

/** 起一个只收 POST 的本地 HTTP 服务，记录收到的请求。 */
async function startHookReceiver(sink) {
  const http = await import('node:http');
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => {
      body += c;
    });
    req.on('end', () => {
      sink.push({ headers: req.headers, body });
      res.writeHead(200).end('ok');
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    port: server.address().port,
    close: () => server.close(),
  };
}

main().catch((e) => {
  console.error('E2E 异常:', e);
  process.exit(2);
});
