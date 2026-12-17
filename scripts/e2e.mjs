#!/usr/bin/env node
/**
 * 端到端验证 · 第 1 部分：账号 / 工作区 / 频道 / 消息（M0 + M1）
 *
 * 覆盖：登录与密码、bootstrap、WS 全链路、@Agent 流式回包、未读、搜索、
 *       编辑、撤回、成员邀请、附件上传下载、权限拒绝。
 *
 * 依赖：服务端在跑（默认 8787），示例 Agent 已连接。
 *   ECHOTEAM_DATA_DIR=/tmp/etdata ./target/debug/echoteam-server &
 *   ECHOTEAM_DATA_DIR=/tmp/etdata ./target/debug/echoteam-agent-demo &
 *   node scripts/e2e.mjs
 */
const BASE = process.env.ECHOTEAM_BASE ?? 'http://127.0.0.1:8787';
const USER = process.env.ECHOTEAM_USER ?? 'admin';
const PASS = process.env.ECHOTEAM_PASS ?? 'admin123';

let failures = 0;
let section = '';
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ` — ${detail}` : ''}`);
  if (!ok) failures += 1;
};
const head = (t) => {
  section = t;
  console.log(`\n── ${t} ──`);
};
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
  return { status: res.status, body: json, ok: res.ok, contentType: res.headers.get('content-type') };
}

async function must(path, opts) {
  const r = await api(path, opts);
  if (!r.ok) throw new Error(`${path} ${r.status}: ${JSON.stringify(r.body)}`);
  return r.body;
}

async function main() {
  head('健康与登录');
  const health = await api('/api/health');
  check('health 可用', health.body?.ok === true);
  check('SQLite 已启用', health.body?.db === true, `${health.body?.db_bytes} bytes`);

  const login = await must('/api/auth/login', {
    method: 'POST',
    body: { username: USER, password: PASS },
  });
  check('登录拿到令牌', typeof login.token === 'string' && login.token.length > 20);
  check('角色是 owner', login.me?.role === 'owner', login.me?.role);
  check('登录返回工作区列表', Array.isArray(login.workspaces) && login.workspaces.length >= 1);
  const token = login.token;

  const bad = await api('/api/auth/login', {
    method: 'POST',
    body: { username: USER, password: 'definitely-wrong' },
  });
  check('错误密码被拒', bad.status === 401, `status=${bad.status}`);
  const noAuth = await api('/api/bootstrap');
  check('未鉴权被拒', noAuth.status === 401);

  head('引导数据');
  const boot = await must('/api/bootstrap', { token });
  check('有工作区', !!boot.workspace?.id, boot.workspace?.name);
  check('有公开频道', boot.channels.some((c) => c.kind === 'public'));
  const agent = boot.members.find((m) => m.kind === 'agent');
  check('成员表含 Agent', !!agent, agent?.username);
  const general = boot.channels.find((c) => c.kind === 'public');
  check('频道带 workspace_id', general.workspace_id === boot.workspace.id);

  const agents = await must('/api/agents', { token });
  const echo = agents.find((a) => a.member.username === 'echo');
  check('示例 Agent 在线', echo?.online === true);

  head('WS 全链路');
  const frames = [];
  const ws = new WebSocket(`${BASE.replace('http', 'ws')}/ws?token=${token}`);
  const waiters = [];
  ws.addEventListener('message', (ev) => {
    const frame = JSON.parse(ev.data);
    frames.push(frame);
    for (const w of waiters.splice(0)) w(frame);
  });
  const nextFrame = (pred, timeoutMs = 20000) =>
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
  await new Promise((res, rej) => {
    ws.addEventListener('open', res, { once: true });
    ws.addEventListener('error', rej, { once: true });
  });

  const hello = await nextFrame((f) => f.type === 'hello');
  check('hello 帧', hello.me?.username === USER);
  const snap = await nextFrame((f) => f.type === 'snapshot');
  check('snapshot 帧', snap.channels.length > 0);
  await nextFrame((f) => f.type === 'unread_summary');
  check('连接即推未读汇总', true);

  ws.send(JSON.stringify({ type: 'subscribe', channel_ids: [general.id] }));
  await nextFrame((f) => f.type === 'history' && f.channel_id === general.id);
  check('订阅补发历史', true);

  head('@Agent 流式回包');
  const marker = `e2e-${Date.now()}`;
  ws.send(
    JSON.stringify({
      type: 'send',
      channel_id: general.id,
      text: `@echo 请复述 ${marker}`,
      client_msg_id: marker,
    }),
  );
  const ack = await nextFrame((f) => f.type === 'ack' && f.client_msg_id === marker);
  check('发送回执', true, ack.message_id);
  const mine = await nextFrame((f) => f.type === 'message_created' && f.message.id === ack.message_id);
  check('自己的消息广播', mine.message.sender_id === boot.me.id, `seq=${mine.message.seq}`);
  check('@提及解析', mine.message.meta.mentions.includes(echo.member.id));

  const agentMsg = await nextFrame(
    (f) => f.type === 'message_created' && f.message.sender_id === echo.member.id,
  );
  check('Agent 消息创建', agentMsg.message.state === 'streaming');
  check('回溯到触发消息', agentMsg.message.reply_to === ack.message_id);

  let deltas = 0;
  const countDelta = (f) => {
    if (f.type === 'block_delta' && f.message_id === agentMsg.message.id) deltas += 1;
    waiters.push(countDelta);
  };
  waiters.push(countDelta);
  await nextFrame(
    (f) => f.type === 'message_state_changed' && f.message_id === agentMsg.message.id && f.state === 'final',
    30000,
  );
  check('收到流式增量', deltas > 3, `deltas=${deltas}`);
  await sleep(300);

  const stored = (await must(`/api/channels/${general.id}/messages?limit=10`, { token })).messages.find(
    (m) => m.id === agentMsg.message.id,
  );
  check('Agent 消息落库', !!stored);
  check('正文含标记', stored?.blocks?.[0]?.text?.includes(marker));
  check(
    '不含思考/工具块（内部过程不进消息）',
    !stored?.blocks?.some((b) => b.type === 'reasoning' || b.type === 'tool'),
    JSON.stringify(stored?.blocks?.map((b) => b.type))
  );
  check('final 状态', stored?.state === 'final');

  head('M1 · 未读 / 编辑 / 撤回 / 搜索');
  // 未读：邀请一个新人，他应该有未读
  const invited = await must('/api/members', {
    method: 'POST',
    token,
    body: { username: `bob${Date.now() % 100000}`, display_name: 'Bob' },
  });
  check('邀请成员', invited.member?.role === 'member');
  check('返回初始密码', typeof invited.password === 'string' && invited.password.length >= 8);

  const bobLogin = await must('/api/auth/login', {
    method: 'POST',
    body: { username: invited.member.username, password: invited.password },
  });
  // 服务端应在"别人往我没看的频道发消息"时主动推 unread_summary——
  // 客户端算不出别人的读游标，这条只能服务端推。
  const bobWs = new WebSocket(`${BASE.replace('http', 'ws')}/ws?token=${bobLogin.token}`);
  const bobFrames = [];
  bobWs.addEventListener('message', (ev) => bobFrames.push(JSON.parse(ev.data)));
  await new Promise((res, rej) => {
    bobWs.addEventListener('open', res, { once: true });
    bobWs.addEventListener('error', rej, { once: true });
  });
  await sleep(600);
  const beforeCount = bobFrames.filter((f) => f.type === 'unread_summary').length;

  // 主账号往 general 发一条，bob 应该收到新的 unread_summary
  await must(`/api/channels/${general.id}/messages`, {
    method: 'POST',
    token,
    body: { text: `未读推送测试 ${Date.now()}` },
  });
  await sleep(900);
  const pushFrames = bobFrames.filter((f) => f.type === 'unread_summary');
  check('新消息后服务端主动推未读汇总', pushFrames.length > beforeCount, `${beforeCount} → ${pushFrames.length}`);
  const latest = pushFrames[pushFrames.length - 1];
  const generalCount = latest?.counts?.find((c) => c.channel_id === general.id)?.count ?? 0;
  check('推送里含该频道的未读计数', generalCount > 0, `count=${generalCount}`);
  bobWs.close();

  const bobUnread = await must('/api/unread', { token: bobLogin.token });
  const generalUnread = bobUnread.find((u) => u.channel_id === general.id);
  check('新成员有未读', (generalUnread?.count ?? 0) > 0, `count=${generalUnread?.count}`);
  check('未读带 first_seq', (generalUnread?.first_seq ?? 0) > 0);

  // 已读推进
  await must(`/api/channels/${general.id}/messages?limit=50`, { token: bobLogin.token });
  const afterRead = (await must('/api/unread', { token: bobLogin.token })).find(
    (u) => u.channel_id === general.id,
  );
  check('拉历史即已读', (afterRead?.count ?? 0) === 0, `count=${afterRead?.count}`);

  // 编辑自己的消息
  const own = await must(`/api/channels/${general.id}/messages`, {
    method: 'POST',
    token,
    body: { text: '原始内容' },
  });
  const edited = await must(`/api/messages/${own.id}`, {
    method: 'PATCH',
    token,
    body: { blocks: [{ type: 'text', text: '编辑后的内容' }] },
  });
  check('编辑生效', edited.blocks[0].text === '编辑后的内容');
  check('记录编辑时间', typeof edited.edited_at === 'number');

  // 别人不能编辑
  const notMine = await api(`/api/messages/${own.id}`, {
    method: 'PATCH',
    token: bobLogin.token,
    body: { blocks: [{ type: 'text', text: '篡改' }] },
  });
  check('不能编辑他人消息', notMine.status === 403, `status=${notMine.status}`);

  // 撤回
  const recalled = await must(`/api/messages/${own.id}`, { method: 'DELETE', token });
  check('撤回后状态', recalled.state === 'deleted');
  check('正文被清空', !recalled.blocks?.[0]?.text?.includes('编辑后'));
  check('seq 保留', recalled.seq === own.seq);

  // 搜索
  const hits = await must(`/api/search?q=${encodeURIComponent(marker)}`, { token });
  check('搜索命中', hits.length >= 1, `hits=${hits.length}`);
  const noHit = await must('/api/search?q=zzz不可能存在的词zzz', { token });
  check('搜索不误命中', noHit.length === 0);
  const shortQ = await api('/api/search?q=a', { token });
  check('过短搜索被拒', shortQ.status === 400);

  // bob 搜不到私有频道
  const privateCh = await must('/api/channels', {
    method: 'POST',
    token,
    body: { name: `secret-${Date.now()}`, kind: 'private', member_ids: [] },
  });
  await must(`/api/channels/${privateCh.id}/messages`, {
    method: 'POST',
    token,
    body: { text: '这是机密内容' },
  });
  const bobHits = await must(`/api/search?q=${encodeURIComponent('机密内容')}`, {
    token: bobLogin.token,
  });
  check('私有频道内容不出现在他人搜索里', bobHits.length === 0);

  head('M1 · 附件');
  const payload = '这是一段测试附件内容';
  const uploaded = await must(`/api/attachments?filename=test.txt&channel_id=${general.id}`, {
    method: 'POST',
    token,
    raw: payload,
    headers: { 'content-type': 'text/plain' },
  });
  check('上传成功', typeof uploaded.attachment?.id === 'string', uploaded.attachment?.id);
  check('返回 URL', uploaded.url?.includes('/api/attachments/'));
  check('sha256 正确', uploaded.attachment.sha256?.length === 64);

  const dl = await fetch(`${BASE}${uploaded.url}`, { headers: { authorization: `Bearer ${token}` } });
  const dlBody = await dl.text();
  check('下载内容一致', dl.ok && dlBody === payload, `status=${dl.status}`);
  check('内容类型保留', dl.headers.get('content-type')?.includes('text/plain'));

  // 附件放进消息
  const withAtt = await must(`/api/channels/${general.id}/messages`, {
    method: 'POST',
    token,
    body: {
      blocks: [
        { type: 'text', text: '看图' },
        { type: 'attachment', name: 'test.txt', url: uploaded.url, mime: 'text/plain', size: payload.length },
      ],
    },
  });
  check('消息可带附件块', withAtt.blocks.some((b) => b.type === 'attachment'));

  const storage = await must('/api/storage', { token });
  check('配额统计非零', storage.used_bytes > 0, `${storage.used_bytes} bytes`);

  // 他人不能下载私有频道附件
  const bobDl = await fetch(`${BASE}${uploaded.url}`, {
    headers: { authorization: `Bearer ${bobLogin.token}` },
  });
  check('公开频道附件他人可读', bobDl.ok === true);

  head('M1 · 改密');
  const changed = await api('/api/me/password', {
    method: 'POST',
    token: bobLogin.token,
    body: { current_password: invited.password, new_password: 'newpass12345' },
  });
  check('改密成功', changed.ok === true);
  const relogin = await api('/api/auth/login', {
    method: 'POST',
    body: { username: invited.member.username, password: 'newpass12345' },
  });
  check('新密码可登录', relogin.ok === true);
  const oldPw = await api('/api/auth/login', {
    method: 'POST',
    body: { username: invited.member.username, password: invited.password },
  });
  check('旧密码失效', oldPw.status === 401);
  const weak = await api('/api/me/password', {
    method: 'POST',
    token: bobLogin.token,
    body: { current_password: 'newpass12345', new_password: 'short' },
  });
  check('弱密码被拒', weak.status === 400);

  ws.close();
  console.log(failures === 0 ? '\n全部通过' : `\n${failures} 项失败`);
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error('E2E 异常:', e);
  process.exit(2);
});
