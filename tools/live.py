"""Exercise the actual HTTP executable over a fresh, disposable PostgreSQL cluster.

No connection string argument, no existing database and no shared credentials.
Only Python's standard library and PostgreSQL's own client tools are used.
"""
import argparse
import concurrent.futures
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
import uuid

LOOP = '127.0.0.1'
DB = 'messages_sandbox'
EVENTS = '"Commands"."DomainEvents"'
JOURNAL = '"ReadModel"."integration_events"'
VIEWS = '"ReadModel"."messages"'
INBOX = '/messages/inbox?role=%40QA&product=Beta'
CURSOR = '/messages/read-cursor?role=%40QA&product=Beta'
SEND = '/messages/send'
STREAM = '/notifications/stream?product=Alpha'


def available_port():
    with socket.socket() as sock:
        sock.bind((LOOP, 0))
        return sock.getsockname()[1]


def wait_for(check, description, timeout=9):
    deadline = time.monotonic() + timeout
    while True:
        if value := check():
            return value
        if time.monotonic() >= deadline:
            raise TimeoutError(description)
        time.sleep(0.06)


def output(cmd, env, data=None):
    return subprocess.run(cmd, input=data, encoding='utf-8', check=True, stdout=subprocess.PIPE,
                          env=env, timeout=45).stdout.strip()


class Stand:
    def __init__(self, binary, pg, folder):
        self.exe = binary
        self.pg = pg
        self.folder = folder
        self.port = available_port()
        self.token = secrets.token_urlsafe(36)
        # A child needs system paths, not the developer's or CI runner's credentials.
        keep = {'SYSTEMROOT', 'WINDIR', 'PATH', 'PATHEXT', 'COMSPEC', 'SYSTEMDRIVE'}
        self.env = {k: v for k, v in os.environ.items() if k.upper() in keep}
        self.env.update(PATH=str(pg) + os.pathsep + self.env['PATH'], LC_ALL='C', PGCLIENTENCODING='UTF8',
                        HOME=str(folder), USERPROFILE=str(folder), APPDATA=str(folder), LOCALAPPDATA=str(folder),
                        TMP=str(folder), TEMP=str(folder), TMPDIR=str(folder), PGPASSWORD=secrets.token_hex(32))
        self.psql = [pg / 'psql', '-X', '-qAt', '-w', '-v', 'ON_ERROR_STOP=1', '-h', LOOP,
                     '-p', str(self.port), '-U', 'messages_owner']

    @contextlib.contextmanager
    def cluster(self):
        # Short private path for libpq's Unix socket. Windows preflight has a
        # separate TCP adapter. psql and the comparison hosts use loopback.
        with contextlib.ExitStack() as cleanup:
            self.env['MESSAGES_PG_SOCKET'] = ('/messages-preflight' if os.name == 'nt' else
                cleanup.enter_context(tempfile.TemporaryDirectory(prefix='messages-pg-', dir='/tmp')))
            with self._cluster():
                yield

    @contextlib.contextmanager
    def _cluster(self):
        data = self.folder / 'data'
        print(output([self.pg / 'initdb', '--version'], self.env), flush=True)
        with tempfile.NamedTemporaryFile(dir=self.folder, delete_on_close=False) as pw:
            pw.write((self.env['PGPASSWORD'] + '\n').encode())
            pw.close()
            output([self.pg / 'initdb', '-D', data, '--no-locale', '-E', 'UTF8', '-U', 'messages_owner',
                    '--auth-host=scram-sha-256', '--auth-local=scram-sha-256', '--pwfile=' + pw.name], self.env)
        ctl = [self.pg / 'pg_ctl', '-D', data, '-w', '-t', '25']
        opts = f'-p {self.port} -h {LOOP} -c log_min_error_statement=panic -c log_statement=none'
        if os.name != 'nt':
            opts += ' -c unix_socket_directories=' + self.env['MESSAGES_PG_SOCKET']
        # Windows pg_ctl hands its standard handles to the postmaster. Waiting
        # for EOF on a captured stdout pipe would wait for cluster shutdown.
        pg_env = {k: v for k, v in self.env.items() if k != 'PGPASSWORD'}
        try:
            subprocess.run([*ctl, '-l', self.folder / 'cluster.log', '-o', opts, 'start'],
                           stdout=subprocess.DEVNULL, env=pg_env, check=True, timeout=40)
            self.password = self.database(DB, 'messages_app')
            yield
        finally:
            if (data / 'postmaster.pid').exists():
                output([*ctl, '-m', 'fast', 'stop'], pg_env)
            print('cluster stopped', flush=True)

    def database(self, name, user):
        if (name, user) not in {(DB, 'messages_app'), ('oracle_access', 'oracle_access'),
                                ('oracle_dotnet', 'oracle_dotnet'), ('oracle_rust', 'oracle_rust')}:
            raise ValueError('unknown sandbox identity')
        password = secrets.token_hex(32)
        output([*self.psql, 'postgres'], self.env,
               f"CREATE USER {user} NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '{password}';\n"
               f'CREATE DATABASE {name} OWNER {user}; REVOKE CONNECT ON DATABASE {name} FROM PUBLIC;\n')
        return password

    def sql(self, sql):
        return output([*self.psql, DB], self.env, sql + ';\n')

    @contextlib.contextmanager
    def lock(self, table):
        p = subprocess.Popen([*self.psql, DB], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             encoding='utf-8', env=self.env)
        try:
            p.stdin.write(f"BEGIN; SET LOCAL idle_in_transaction_session_timeout='15s'; LOCK TABLE {table} IN SHARE MODE;\n\\echo locked\n")
            p.stdin.flush()
            assert p.stdout.readline().strip() == 'locked'
            yield
        finally:
            p.communicate('ROLLBACK;\n', timeout=18)
            assert p.returncode == 0

    @contextlib.contextmanager
    def api(self, secure=None):
        self.http = available_port()
        env = dict(self.env, MESSAGES_HTTP_PORT=str(self.http), MESSAGES_PG_PORT=str(self.port),
                   PGPASSWORD=self.password)
        if secure is None:
            env['MESSAGES_LOCAL_TOKEN'] = self.token
            profile = '--local-budget'
        else:
            assert set(secure) == {'MESSAGES_JWT_KEY', 'MESSAGES_ACCESS_PORT', 'MESSAGES_ACCESS_TOKEN'}
            env.update(secure)
            profile = '--secure-budget'
        p = subprocess.Popen([self.exe, profile], env=env, stdin=subprocess.DEVNULL)
        try:
            def ready():
                if p.poll() is not None:
                    raise RuntimeError(f'Messages exited before ready: {p.returncode}')
                try:
                    return self.call('/hc', auth=False) == 'ok'
                except ConnectionRefusedError:
                    return False
            wait_for(ready, 'Messages startup', 30)
            yield
        finally:
            if p.poll() is None:
                p.terminate()
            p.wait(timeout=10)

    def call(self, path, body=None, status=200, auth=True, headers=None, raw=False):
        supplied = dict(headers or {})
        if auth:
            supplied['Authorization'] = 'Bearer ' + self.token
        actual, response, data = self.exchange(path, body, supplied)
        assert actual == status, (path, status, actual)
        return (response, data) if raw else (json.loads(data) if data else None)

    def exchange(self, path, body, supplied):
        if body is not None:
            supplied['Content-Type'] = 'application/json; charset=utf-8'
            body = json.dumps(body, ensure_ascii=False).encode()
        conn = http.client.HTTPConnection(LOOP, self.http, timeout=18)
        try:
            conn.request('POST' if body else 'GET', path, body, supplied)
            reply = conn.getresponse()
            return reply.status, reply.headers, reply.read().decode()
        finally:
            conn.close()

    def replay(self, cursor):
        conn = http.client.HTTPConnection(LOOP, self.http, timeout=5)
        try:
            conn.request('GET', STREAM, headers={'Authorization': 'Bearer ' + self.token, 'Last-Event-ID': cursor})
            response = conn.getresponse()
            assert response.status == 200 and response.headers['Content-Type'].startswith('text/event-stream')
            fields = {}
            while line := response.readline().decode().strip():
                key, value = line.split(': ', 1)
                fields[key] = value
            pointer = json.loads(fields['data'])
            assert fields['id'] == pointer['eventId'] and fields['event'] == pointer['eventType']
            return pointer
        finally:
            conn.close()


def guid():
    return str(uuid.uuid4())


def exercise(s):
    msg = dict(product='Alpha', role='@BE', to='@Local + @QA@Beta', text='Привет, Rattle! 📨',
               correlationToken=guid(), extendedFields={'trace': 'sample'})
    token = msg['correlationToken']
    count = lambda table: int(s.sql(f'SELECT count(*) FROM {table}'))
    with s.api():
        assert s.call('/health', auth=False)['status'] == 'ok'
        s.call(SEND, msg, status=401, auth=False)
        s.call(INBOX, status=401, auth=False, headers={'Authorization': 'Bearer invalid'})
        s.call('/messages/inbox?role=%40QA', status=400)
        for text in [' ', 'x\ufffd', 'x\0', 'я' * 16385, 'ghp_' + '0' * 36]:
            refused = s.call(SEND, dict(msg, text=text), status=400)
            assert refused['success'] is False and refused['reasons']
        assert count(EVENTS) == count(JOURNAL) == 0
        print('PASS auth, malformed input, rejected commands: zero durable side effects', flush=True)
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            with s.lock(VIEWS):
                with s.lock(JOURNAL):
                    work = pool.submit(s.call, SEND, msg)
                    wait_for(lambda: count(EVENTS) == 1, 'event commit')
                    wait_for(lambda: s.sql("SELECT count(*) FROM pg_stat_activity WHERE usename='messages_app' AND wait_event_type='Lock' AND query LIKE '%integration_events%'") != '0', 'journal lock')
                    assert not work.done() and count(JOURNAL) == 0
                answer = work.result(timeout=6)
                assert answer['success'] and answer['reasons'] == []
                mid = answer['messageId']
                assert uuid.UUID(mid).int and count(JOURNAL) == 2
                assert s.call('/messages/recent')['messages'] == []
            recent = wait_for(lambda: s.call('/messages/recent')['messages'], 'async projection')
            assert recent[0]['messageId'] == mid and recent[0]['text'] == msg['text']
            print('PASS event COMMIT → journal lock → HTTP 200 while projection blocked → recent', flush=True)
            assert s.call(CURSOR)['lastReadAt'] is None
            assert s.call('/messages/inbox?role=%40QA&product=Alpha')['messages'] == []
            page = s.call(INBOX)
            assert page['messages'] == [dict(messageId=mid, product='Alpha', text=msg['text'],
                                             timestamp=recent[0]['timestamp'], **{'from': '@BE'})]
            assert s.call(CURSOR)['lastReadAt'] == page['readUpTo'] == page['storeVersion']
            second = s.call(INBOX)
            assert not second['messages'] and second['storeVersion'] == page['storeVersion']
            assert page['readUpTo'] == s.call('/messages/last-timestamp')
            assert s.call(SEND, msg) == answer and count(EVENTS) == 1
            s.call(SEND, dict(msg, role='@Other'), status=409)
            s.call(SEND, dict(msg, product='Beta'), status=409)
            assert s.call('/messages/recent?product=Beta')['messages'] == []
            print('PASS send → inbox, sender/recipient scope, cursor, original watermark, retry', flush=True)
            pointers = json.loads(s.sql(f'SELECT json_agg("Payload" ORDER BY "Sequence") FROM {JOURNAL}'))
            ptr = pointers[1]
            identity = ('chat.message-addressed.v1|' + uuid.UUID(mid).hex + '|Beta|@QA').encode()
            expected = str(uuid.UUID(bytes_le=hashlib.md5(identity, usedforsecurity=False).digest()))
            assert ptr == dict(eventId=expected, eventType='chat.message-addressed.v1', messageId=mid,
                               correlationId=token, product='Alpha', to='@QA@Beta', version=page['storeVersion'],
                               occurredAt=page['storeVersion'], **{'from': '@BE'})
            assert s.replay(pointers[0]['eventId']) == ptr
            s.call(STREAM, status=400, headers={'Last-Event-ID': guid()}, raw=True)
            headers, metrics = s.call('/metrics', raw=True, auth=False)
            assert headers['Content-Type'] == 'text/plain; charset=utf-8; version=0.0.4'
            assert 'chat_sse_events_sent_total{' in metrics and 'Chat.Sse"} 1' in metrics
            assert 'http_route="notifications/stream",http_request_method="GET",http_response_status_code="200"} 1\n' in metrics
            print('PASS durable pointers without text, .NET IDs, SSE replay, unknown cursor and metrics', flush=True)
            aid = guid()
            for _ in range(2):
                s.call(f'/messages/{mid}/attachments', dict(role='@BE', correlationToken=guid(), attachmentId=aid))
            read = dict(addressee='@QA@Beta', correlationToken=guid())
            s.call(f'/messages/{mid}/read', read)
            s.call(f'/messages/{guid()}/read', dict(read, correlationToken=guid()), 404)
            search = '/messages/search?product=Alpha&from=%40BE&to=%40QA%40Beta&text=Rattle'
            wait_for(lambda: s.call(search)[0]['readReceipts'], 'read receipt projection')
            view = s.call(search)[0]
            assert view['id'] == mid and view['attachments'] == [aid] and view['extendedFields'] == msg['extendedFields']
            assert s.call(CURSOR)['lastReadAt'] == view['readReceipts'][0]['moment']
            assert count(EVENTS) == 4 and count(JOURNAL) == 2
            print('PASS attachments, idempotent attachment, receipt, search and 404', flush=True)
            race = dict(msg, correlationToken=guid(), to='@Race', text='race')
            ids = {x['messageId'] for x in pool.map(lambda _: s.call(SEND, race), range(8))}
            assert len(ids) == 1 and count(EVENTS) == 5 and count(JOURNAL) == 3
            print('PASS 8 concurrent HTTP sends, one committed owner and one pointer', flush=True)
        s.sql(f'REVOKE INSERT ON {EVENTS} FROM messages_app')
        failing = dict(msg, correlationToken=guid())
        try:
            headers, _ = s.call(SEND, failing, status=500, raw=True)
            assert headers['X-Correlation-Id'] == failing['correlationToken']
            assert count(EVENTS) == 5 and count(JOURNAL) == 3
        finally:
            s.sql(f'GRANT INSERT ON {EVENTS} TO messages_app')
        print('PASS denied event insert: 500, correlation header, no publication', flush=True)
        metrics = s.call('/metrics', raw=True, auth=False)[1]
        assert 'http_route="messages/send",http_request_method="POST",http_response_status_code="500"} 1\n' in metrics
        assert failing['correlationToken'] not in metrics and s.token not in metrics
        cursor = s.call(CURSOR)
    # Simulate lost projections and an interrupted append, not lost source events.
    s.sql(f'TRUNCATE {VIEWS}, "ReadModel"."inbox"; DELETE FROM {JOURNAL} WHERE "Id"=\'{expected}\'')
    with s.api():
        assert count(EVENTS) == 5 and count(JOURNAL) == 3 and count(VIEWS) == 2
        assert s.call(CURSOR) == cursor and not s.call(INBOX)['messages']
        assert s.call(search) == [view] and s.call(SEND, msg) == answer
        assert s.call('/messages/inbox?role=%40Local&product=Alpha')['messages'][0]['messageId'] == mid
        print('PASS cold process restart, rebuild from deltas, journal backfill, saved cursor and retry', flush=True)
        lost = dict(msg, correlationToken=guid(), text='notifier outage', to='@Ops')
        s.sql(f'REVOKE INSERT ON {JOURNAL} FROM messages_app')
        try:
            hit = s.call(SEND, lost)
            assert hit['success'] and count(EVENTS) == 6 and count(JOURNAL) == 3
        finally:
            s.sql(f'GRANT INSERT ON {JOURNAL} TO messages_app')
        wait_for(lambda: count(JOURNAL) == 4 and count(VIEWS) == 3, 'repair without process restart', timeout=18)
        assert s.call(SEND, lost) == hit and count(EVENTS) == 6
        print('PASS journal outage after event commit: read back token, repair in process, no second send', flush=True)

    # Emulate an offline import into our fixture only. interop.py separately
    # copies unmodified rows from real .NET and Rust writers on a new cluster.
    s.sql(f'''UPDATE {EVENTS} SET "BoundedContext"='IMessages' WHERE "Id"='{mid}';
              TRUNCATE {VIEWS}, "ReadModel"."inbox", {JOURNAL}''')
    history = s.sql(f'''SELECT jsonb_agg(e ORDER BY "Version") FROM {EVENTS} e WHERE "Id"='{mid}' ''')
    with s.api():
        assert s.call(search) == [view] and s.call(SEND, msg) == answer
        assert count(JOURNAL) == 4 and count(EVENTS) == 6
        a = dict(role='@BE', correlationToken=guid(), attachmentId=guid())
        path = f'/messages/{mid}/attachments'
        assert s.call(path, a) == s.call(path, a)
        wait_for(lambda: s.call(search)[0]['attachments'] == [aid, a['attachmentId']], 'imported stream append')
        other = s.call(SEND, dict(msg, to='@New', correlationToken=guid()))['messageId']
        assert s.sql(f'''SELECT "BoundedContext" FROM {EVENTS} WHERE "Id"='{other}' ''') == 'Chat'
        assert s.sql(f'''SELECT count(*) FROM {EVENTS} WHERE "Id"='{mid}' AND "BoundedContext"='IMessages' ''') == '5'
        assert history == s.sql(f'''SELECT jsonb_agg(e ORDER BY "Version") FROM {EVENTS} e
                                    WHERE "Id"='{mid}' AND "CorrelationToken"<>'{a['correlationToken']}' ''')
    with s.api():
        assert count(EVENTS) == 8 and count(JOURNAL) == 5
        assert s.call(search)[0]['attachments'] == [aid, a['attachmentId']]
        assert s.call(path, a)['messageId'] == mid and count(EVENTS) == 8
    print('PASS CLR IMessages + Chat streams: replay, append, restart, no rewrite of historical records', flush=True)
    s.sql(f'''UPDATE {EVENTS} SET "BoundedContext"='Unrelated' WHERE "Id"='{other}' ''')
    env = dict(s.env, MESSAGES_PG_PORT=str(s.port), MESSAGES_LOCAL_TOKEN=s.token, PGPASSWORD=s.password)
    refused = subprocess.run([s.exe, '--local-budget'], env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    assert refused.returncode == 1 and not refused.stdout and b'startup replay failed' in refused.stderr
    print('PASS unrelated context still rejected during startup replay', flush=True)


def demo(s):
    """Two independent agents and a disposable loopback policy fixture."""
    from protected import demo_session
    with demo_session(s) as (request, set_grant):
        print('JWT · Отправитель @BE (Alpha), адресат @QA (Beta). Текст → POST /messages/send.')
        print('Команды: /inbox, /cursor, /recent, /search, /deny, /allow, /exit. Кластер временный.')
        while True:
            try:
                text = input('Messages> ')
            except EOFError:
                return
            if text == '/exit':
                return
            if text in ('/deny', '/allow'):
                set_grant(text == '/allow')
                print('Тестовый AccessControl: отправка ' + ('разрешена.' if text == '/allow' else 'запрещена.'))
                continue
            routes = {'/inbox': INBOX, '/cursor': CURSOR, '/recent': '/messages/recent', '/search': '/messages/search'}
            if text in routes:
                status, result = request(routes[text], reader=text in ('/inbox', '/cursor'))
            elif text.startswith('/'):
                print('Неизвестная команда. Для выхода: /exit')
                continue
            else:
                payload = dict(product='Alpha', role='@BE', to='@QA@Beta', text=text, correlationToken=guid())
                status, result = request(SEND, payload)
            if status == 200 and text not in routes:
                print('HTTP 200. Жду доступности сообщения в проекции…')
                wait_for(lambda: any(m['messageId'] == result['messageId'] for m in request('/messages/recent')[1]['messages']),
                         'demo projection')
            else:
                print(f'HTTP {status}')
            print(json.dumps(result, ensure_ascii=False, indent=2))


def main():
    if not __debug__:
        raise RuntimeError('Assertions required')
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('binary', type=Path)
    cli.add_argument('--pg-bin', type=Path, required=True)
    cli.add_argument('--demo', action='store_true', help='interactive client instead of the integration tests')
    args = cli.parse_args()
    tmp = Path(__file__).resolve().parents[1] / '.tools'
    tmp.mkdir(exist_ok=True)
    if args.demo:
        suites = [demo]
    else:
        from inbox import exercise_inbox
        from protected import exercise_secure
        suites = [exercise, exercise_secure, exercise_inbox]
    for suite in suites:
        with tempfile.TemporaryDirectory(prefix='cluster-', dir=tmp) as folder:
            stand = Stand(args.binary.resolve(strict=True), args.pg_bin.resolve(strict=True), Path(folder))
            with stand.cluster():
                suite(stand)


if __name__ == '__main__':
    main()
