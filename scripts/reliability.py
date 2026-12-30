"""隔离回归：cargo build -p echoteam-server 后用 Python 3.11+ 和 websockets 运行。"""
import asyncio
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
import tempfile
from time import perf_counter
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import websockets


async def send(ws, **frame):
    await ws.send(json.dumps(frame))


async def receive(ws, kind, seen):
    async with asyncio.timeout(8):
        async for data in ws:
            frame = json.loads(data)
            seen.append(frame)
            if frame['type'] == kind:
                return frame
            if frame['type'] == 'error':
                raise AssertionError(frame['code'])
    raise AssertionError(f'connection closed before {kind}')


async def exercise(addr, password, root):
    def api(path, body=None, token=None):
        headers = {'Content-Type': 'application/json'}
        if token:
            headers['Authorization'] = f'Bearer {token}'
        data = json.dumps(body).encode() if body is not None else None
        with urlopen(Request(f'http://{addr}/api/{path}', data, headers), timeout=5) as r:
            return json.load(r)

    login = api('auth/login', {'username': 'admin', 'password': password})
    token = login['token']
    channel = next(c['id'] for c in api('bootstrap', token=token)['channels'] if c['kind'] == 'public')
    path = f'channels/{channel}/messages'
    frames, events = [], []
    async with websockets.connect(f'ws://{addr}/ws?token={token}') as user, \
            websockets.connect(f'ws://{addr}/ws/agent') as agent:
        await send(agent, type='register', token=(root / 'data/agent-token.txt').read_text().strip())
        assert (await receive(agent, 'registered', events))['message_ack'] is True
        await send(user, type='subscribe', channel_ids=[channel])
        await receive(user, 'history', frames)
        msg = dict(type='send_message', channel_id=channel, client_msg_id='retry-1',
                   blocks=[dict(type='text', text='agent reply')])
        await send(agent, **msg)
        first = await receive(agent, 'message_ack', events)
        assert first['seq'] > 0 and first['client_msg_id'] == msg['client_msg_id']
        await send(agent, **msg)
        assert await receive(agent, 'message_ack', events) == first
        await send(agent, **{**msg, 'blocks': [], 'client_msg_id': 'empty'})
        rejected = await receive(agent, 'message_rejected', events)
        assert rejected['client_msg_id'] == 'empty' and rejected['code'] == 'empty'
        # 不携带 CID 的旧客户端收到的下一条响应不能是未知的 ACK。
        del msg['client_msg_id']
        await send(agent, **msg)
        await send(agent, type='query_history', request_id='legacy', channel_id=channel, limit=10)
        snapshot = await receive(agent, 'history', events)
        assert sum(f['type'] == 'message_ack' for f in events) == 2
        assert sum(m['id'] == first['message_id'] for m in snapshot['messages']) == 1
        body = dict(text='@echo concurrent', client_msg_id='retry-1')
        replies = await asyncio.gather(
            *(asyncio.to_thread(api, path, body, token) for _ in range(12)),
            send(user, type='send', channel_id=channel, **body))
        ack = await receive(user, 'ack', frames)
        assert {r['id'] for r in replies[:-1]} == {ack['message_id']}
        task = (await receive(agent, 'task', events))['task']
        assert task['trigger']['message']['id'] == ack['message_id']
        # 用有序响应作屏障，不依赖任意等待时间。
        await send(agent, type='query_history', request_id='barrier', channel_id=channel, limit=10)
        await receive(agent, 'history', events)
        assert sum(f['type'] == 'task' for f in events) == 1
        await send(agent, type='task_accept', task_id=task['task_id'])
        await send(agent, type='fail', task_id=task['task_id'], error='internal-detail')
        failure = await receive(user, 'error', frames)
        assert failure['code'] == 'agent_unreachable' and 'internal-detail' not in failure['message']
        assert sum(f['type'] == 'message_created' and f['message']['id'] == ack['message_id'] for f in frames) == 1
        stored = api(path, token=token)['messages']
        assert [m['id'] for m in stored if m.get('meta', {}).get('client_msg_id') == 'retry-1'] == [first['message_id'], ack['message_id']]
        await send(user, type='send', channel_id=channel, text='@echo disconnect', client_msg_id='retry-2')
        second = (await receive(agent, 'task', events))['task']
        await agent.close()
        assert (await receive(user, 'error', frames))['code'] == 'agent_unreachable'
    endpoint = f'channels/{channel}/agent-tasks'
    tasks = api(endpoint, token=token)['tasks']
    assert [t['status'] for t in tasks] == ['interrupted', 'failed'], tasks
    assert set(tasks[0]) == {'task_id', 'trigger_message_id', 'agent_id', 'status', 'created_at', 'updated_at'}
    assert api(endpoint + '?limit=1', token=token)['tasks'] == tasks[:1]
    other = api('members', {'username': 'outsider', 'display_name': 'Other'}, token)
    outsider = api('auth/login', {'username': 'outsider', 'password': other['password']})['token']
    private = api('channels', {'name': 'private-test', 'kind': 'private'}, token)
    restricted = f"channels/{private['id']}/agent-tasks"
    assert api(restricted, token=token)['tasks'] == []
    for url, auth, expected in [(endpoint, None, (401,)), (restricted, outsider, (403, 404))]:
        try:
            api(url, token=auth)
        except HTTPError as error:
            assert error.code in expected, error.code
        else:
            raise AssertionError('task list should be private')
    if os.environ.get('TEST_WEB_DIST'):
        from playwright.async_api import async_playwright
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(executable_path=pw.chromium.executable_path)
            page = await browser.new_page(viewport={'width': 1520, 'height': 900})
            page.set_default_timeout(8000)
            await page.goto(f'http://{addr}/')
            await page.evaluate("token => localStorage.setItem('echoteam.token',token)", token)
            await page.reload()
            panel = page.get_by_role('button', name='展开成员栏')
            history = page.get_by_role('button', name='Agent 任务记录')
            await panel.or_(history).first.wait_for()
            if await panel.is_visible():
                await panel.click()
            await history.click()
            await page.get_by_text('任务：' + second['task_id'], exact=True).wait_for()
            # 在浏览器侧模拟发送后收不到回执，不让测试消息真的到达服务器。
            await page.add_init_script("""(() => {
                const send = WebSocket.prototype.send;
                WebSocket.prototype.send = function(data) {
                    if (typeof data === 'string' && data.includes('probe-unconfirmed')) {
                        localStorage.setItem('probe-count', String(Number(localStorage.getItem('probe-count')) + 1));
                        return;
                    }
                    return send.call(this,data);
                };
            })()""")
            await page.reload()
            editor = page.locator('.composer-bar textarea:visible').first
            await editor.fill('probe-unconfirmed')
            await editor.press('Enter')
            await page.wait_for_function("localStorage.getItem('probe-count') === '1'")
            await page.reload()
            await page.get_by_text('probe-unconfirmed', exact=True).first.wait_for()
            assert await page.evaluate("localStorage.getItem('probe-count')") == '1'
            print('PASS: IndexedDB recovery without automatic resend')
            await browser.close()
            print('PASS: Chromium channel task history')
    print('PASS: channel tasks order, limit, metadata, auth and private access')
    with sqlite3.connect(root / 'data/echoteam.db') as db:
        rows = dict(db.execute('SELECT task_id,status FROM agent_tasks'))
        assert rows[task['task_id']] == 'failed', rows
        assert rows[second['task_id']] == 'interrupted', rows
    print('PASS: Agent ACK/rejection/legacy, HTTP+WS retries, single broadcast/task, pre-Begin Fail and disconnect')


    try:
        api('admin/performance', token=token)
    except HTTPError as e:
        assert e.code == 404
    else:
        raise AssertionError('metrics must be disabled by default')
    return login['me']['id'], token, outsider, channel, api


async def baseline(agent, events, token, outsider, channel, api):
    for auth, status in [(None, 401), (outsider, 404)]:
        try:
            api('admin/performance', token=auth)
        except HTTPError as e:
            assert e.code == status
        else:
            raise AssertionError('metrics access should be denied')
    metrics = lambda: api('admin/performance', token=token)
    path = f'channels/{channel}/messages'
    # 同样的 4096 字节，比较两种上游分片粒度，不改变服务端提交策略。
    for count in (256, 32):
        before = metrics()
        body = dict(text='@echo baseline', client_msg_id=f'bench-{count}')
        trigger = api(path, body, token)
        assert api(path, body, token)['id'] == trigger['id']
        tid = (await receive(agent, 'task', events))['task']['task_id']
        start = perf_counter()
        await send(agent, type='begin', task_id=tid, blocks=[dict(type='text', text='')])
        for _ in range(count):
            await send(agent, type='delta', task_id=tid, block_index=0, delta='x' * (4096 // count))
        await send(agent, type='end', task_id=tid)
        await send(agent, type='query_history', channel_id=channel, request_id=str(count), limit=5)
        history = (await receive(agent, 'history', events))['messages']
        elapsed = perf_counter() - start
        reply = next(m for m in history if m.get('reply_to') == trigger['id'])
        assert reply['state'] == 'final' and reply['blocks'][0]['text'] == 'x' * 4096
        after = metrics()
        def diff(group, key):
            return after[group][key] - before[group][key]
        assert diff('messages', 'created') == diff('messages', 'duplicate') == 1
        assert diff('hub', 'dispatch_ok') == 1 and after['hub']['active_tasks'] == 0
        assert diff('database', 'delta_ok') == count and diff('database', 'delta_input_bytes') == 4096
        print(json.dumps(dict(deltas=count, elapsed_ms=round(elapsed*1000, 2),
                              json_bytes=diff('database', 'delta_json_bytes'),
                              delta_ms=round(diff('database','delta_ns')/1e6, 2))))
    before = metrics()
    started = perf_counter()
    for batch in range(10):
        await asyncio.gather(*(asyncio.to_thread(api, path, dict(text=f'load-{batch}-{i}'), token)
                               for i in range(8)))
    after = metrics()
    elapsed = perf_counter() - started
    assert diff('messages','created') == 80
    assert diff('executor','rejected') == 0
    enabled = after['executor']['enabled']
    assert diff('executor','started') >= 160 if enabled else not diff('executor','started')
    ticks = diff('executor','ticks')
    print(dict(offload=enabled, wall_ms=round(elapsed*1000,2), ticks=ticks,
               lag_us=round(diff('executor','lag_ns')/ticks/1000,1) if ticks else None,
               slow_ticks=diff('executor','slow_ticks')))
    print(json.dumps(dict(sends=80, avg_service_us=round(diff('messages','total_ns')/80000, 1),
                          avg_lock_us=round(diff('database','lock_wait_ns')/diff('database','lock_count')/1000, 2))))


async def sdk_probe(binary, addr, root, token, _, channel, api):
    metrics = lambda: api('admin/performance', token=token)
    path = f'channels/{channel}/messages'
    for mode in ('0', '1'):
        async with asyncio.timeout(10):
            while metrics()['hub']['online_agents']:
                await asyncio.sleep(.02)
        env = dict(os.environ, PROBE_URL=f'ws://{addr}/ws/agent', ECHOTEAM_STREAM_BATCH=mode,
                   PROBE_TOKEN=(root / 'data/agent-token.txt').read_text().strip())
        with subprocess.Popen([binary.parent / 'examples/stream_probe'], env=env) as probe:
            try:
                async with asyncio.timeout(10):
                    while not metrics()['hub']['online_agents']:
                        await asyncio.sleep(.02)
                    before = metrics()['database']
                    trigger = api(path, dict(text='@echo probe'), token)
                    while True:
                        rows = api(path + '?limit=5', token=token)['messages']
                        if any(m.get('reply_to') == trigger['id'] and m['state'] == 'final'
                               and m['blocks'][0]['text'] == 'x' * 4096 for m in rows):
                            break
                        await asyncio.sleep(.02)
                    after = metrics()['database']
                    diff = {k: after[k]-before[k] for k in after if k.startswith('delta_')}
                    assert diff['delta_input_bytes'] == 4096 and not diff['delta_err']
                    assert (diff['delta_ok'] == 256 if mode == '0' else diff['delta_ok'] < 64)
                    print('SDK batch=' + mode, diff)
            finally:
                probe.kill()


async def main():
    binary = Path(__file__).resolve().parents[1] / 'target/debug/echoteam-server'
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        addr = '127.0.0.1:%d' % probe.getsockname()[1]
        probe.close()
        password = secrets.token_urlsafe(24)
        env = {k: v for k, v in os.environ.items() if not k.startswith('ECHOTEAM_')}
        env['ECHOTEAM_DB_OFFLOAD'] = os.environ.get('TEST_DB_OFFLOAD', '1')
        env.update(ECHOTEAM_BIND=addr, ECHOTEAM_ADMIN_PASSWORD=password, ECHOTEAM_DATA_DIR=str(Path(tmp) / 'data'))
        if os.environ.get('TEST_WEB_DIST'):
            env['ECHOTEAM_WEB_DIR'] = str(Path(os.environ['TEST_WEB_DIST']).resolve(strict=True))
        for restart in (False, True):
            with subprocess.Popen([binary], cwd=tmp, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as server:
                try:
                    async with asyncio.timeout(12):
                        while server.poll() is None:
                            try:
                                _, writer = await asyncio.open_connection('127.0.0.1', int(addr.split(':')[1]))
                            except ConnectionRefusedError:
                                await asyncio.sleep(0.05)
                                continue
                            writer.close()
                            await writer.wait_closed()
                            break
                        else:
                            raise RuntimeError('isolated server failed to start')
                    if not restart:
                        owner, *args = await exercise(addr, password, Path(tmp))
                        env['ECHOTEAM_METRICS_OWNER_ID'] = owner
                    else:
                        async with websockets.connect(f'ws://{addr}/ws/agent') as agent:
                            await send(agent, type='register', token=Path(tmp, 'data/agent-token.txt').read_text().strip())
                            events = []
                            await receive(agent, 'registered', events)
                            task = (await receive(agent, 'task', events))['task']
                            assert task['task_id'] == pending
                            with sqlite3.connect(Path(tmp, 'data/echoteam.db')) as db:
                                rows = dict(db.execute('SELECT task_id,status FROM agent_tasks'))
                                assert rows[unknown] == 'interrupted' and rows[pending] == 'dispatching', rows
                            print('PASS: seeded restart restores only pending task')
                            await send(agent, type='fail', task_id=pending, error='test complete')
                            await baseline(agent, events, *args)
                        if os.getenv('TEST_SDK') == '1':
                            await sdk_probe(binary, addr, Path(tmp), *args)
                finally:
                    server.terminate()
                    try:
                        server.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        server.kill()


            if not restart:
                # 只在已停止的隔离库构造两个崩溃窗口，不接触用户数据。
                with sqlite3.connect(Path(tmp, 'data/echoteam.db')) as db:
                    pending, unknown = [r[0] for r in db.execute('SELECT task_id FROM agent_tasks ORDER BY rowid')]
                    db.execute("UPDATE agent_tasks SET status=CASE WHEN task_id=? THEN 'pending' ELSE 'running' END", (pending,))


if __name__ == '__main__':
    asyncio.run(main())
