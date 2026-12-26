"""Optional black-box Messages comparison. Supply trusted binaries, never URLs or an existing DB."""
import argparse
import contextlib
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import time
from urllib.parse import urlencode
import uuid

from live import DB, EVENTS, JOURNAL, LOOP, SEND, Stand, available_port, guid, output, wait_for
from protected import _jwt


def request(port, path, jwt=None, data=None, status=200):
    headers = {'Authorization': 'Bearer ' + jwt} if jwt else {}
    if data is not None:
        headers['Content-Type'] = 'application/json'
    conn = http.client.HTTPConnection(LOOP, port, timeout=16)
    try:
        conn.request('POST' if data is not None else 'GET', path,
                     json.dumps(data).encode() if data is not None else None, headers)
        res = conn.getresponse()
        assert res.status == status, (path, status, res.status)
        body = res.read()
        if not body:
            return None
        return json.loads(body)
    finally:
        conn.close()


@contextlib.contextmanager
def reference(stand, name, binary, key, machine=None, access=None):
    # Each process owns its own temporary database; never use loaded application settings.
    database = 'oracle_' + name
    password = stand.database(database, database)
    port = available_port()
    folder = stand.folder / name
    folder.mkdir()
    env = {k: v for k, v in stand.env.items() if k.upper() in {'SYSTEMROOT', 'WINDIR', 'PATH', 'PATHEXT', 'TEMP', 'TMP', 'TMPDIR'}}
    env.update(HOME=str(folder), USERPROFILE=str(folder), APPDATA=str(folder), LOCALAPPDATA=str(folder),
               DOTNET_CLI_HOME=str(folder), DOTNET_CLI_TELEMETRY_OPTOUT='1', DOTNET_NOLOGO='1',
               DOTNET_GENERATE_ASPNET_CERTIFICATE='false', AuthMode='required', NO_PROXY='*')
    if name == 'rust':
        cmd = [binary]
        dsn = f'postgres://{database}:{password}@{LOOP}:{stand.port}/{database}?sslmode=disable'
        env.update(CHAT_JWT_SIGNING_KEY=key, CHAT_LISTEN_ADDR=f'{LOOP}:{port}', DEPLOYMENT_PROFILE='BudgetCqrs',
                   CHAT_POSTGRES_URL=dsn, CHAT_READ_POSTGRES_URL=dsn, CHAT_ACCESS_CONTROL_TOKEN=machine,
                   CHAT_ACCESS_CONTROL_URL=f'http://{LOOP}:{access}/', CHAT_SSE_HEARTBEAT_MS='250')
    else:
        cmd = [shutil.which('dotnet'), binary]
        dsn = f'Host={LOOP};Port={stand.port};Database={database};Username={database};Password={password};SSL Mode=Disable'
        env.update(Jwt__SigningKey=key, ConnectionStrings__CommandDb=dsn, ConnectionStrings__ReadDb=dsn,
                   ASPNETCORE_ENVIRONMENT='Production', ASPNETCORE_URLS=f'http://{LOOP}:{port}',
                   Logging__LogLevel__Default='Warning')
        if access is not None:
            env.update(Services__AccessControl=f'http://{LOOP}:{access}/', Services__AccessControlToken=machine)
    # Only give a child process the generated secrets in memory. Do not retain logs or echo DSNs.
    proc = subprocess.Popen(cmd, cwd=folder, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        def healthy():
            if proc.poll() is not None:
                raise RuntimeError(f'{name} exited at startup: {proc.returncode}')
            try:
                return request(port, '/hc') == 'ok'
            except ConnectionRefusedError:
                return False
        wait_for(healthy, f'{name} startup', 40)
        print(f'{name} ready on loopback', flush=True)
        yield port
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def compare(s, args):
    key = secrets.token_urlsafe(48)
    source, peer = 'SandboxOne', 'SandboxTwo'
    sender, recipient = '@BE', '@QA'
    target = recipient + '@' + peer

    def token(product, role, kind='agent'):
        return _jwt(key, dict(iss='chat', aud='chat', exp=int(time.time()) + 600, product=product, role=role, kind=kind))

    owner, author, reader = token(source, '@EX'), token(source, sender), token(peer, recipient)
    machine = token('Chat', '@Messages', 'service')
    msg = dict(product=source, role=sender, to=target, correlationToken=guid(), text='Тест UTF-8 📨\n\tизолировано',
               extendedFields={'fixture': 'interop'})
    foreign = '/messages/recent?product=' + peer
    query = '?' + urlencode(dict(role=recipient, product=peer))
    attach = dict(correlationToken=guid(), role=sender, attachmentId=guid())
    seen = dict(correlationToken=guid(), addressee=target)
    with contextlib.ExitStack() as stack:
        access = stack.enter_context(reference(s, 'access', args.access, key))
        hosts = {}
        for name, path in [('dotnet', args.dotnet), ('rust', args.rust)]:
            if path:
                hosts[name] = stack.enter_context(reference(s, name, path, key, machine, access))
        security = {'MESSAGES_JWT_KEY': key, 'MESSAGES_ACCESS_TOKEN': machine, 'MESSAGES_ACCESS_PORT': str(access)}
        app = stack.enter_context(contextlib.ExitStack())
        app.enter_context(s.api(secure=security))
        hosts['rattle'] = s.http
        identities = ['messages_app'] + ['oracle_' + name for name in hosts if name != 'rattle'] + ['oracle_access']
        assert s.sql('''SELECT count(*) FROM pg_roles r CROSS JOIN pg_database d
                        WHERE r.rolname <> 'messages_owner' AND r.rolcanlogin AND d.datname IN
                        ('messages_sandbox', 'oracle_dotnet', 'oracle_access', 'oracle_rust')
                        AND has_database_privilege(r.oid, d.oid, 'CONNECT') AND d.datdba <> r.oid''') == '0'
        assert int(s.sql('''SELECT count(*) FROM pg_roles WHERE rolcanlogin AND NOT rolsuper
                            AND NOT rolcreatedb AND NOT rolcreaterole''')) == len(identities)
        print(f'PASS {len(identities)} distinct restricted database roles, no cross-service CONNECT', flush=True)

        def grant(mode, destination, enable):
            action = 'grant' if enable else 'revoke'
            form = dict(subjectProduct=source, subjectRole=sender, target=destination, correlationToken=guid(),
                        expiresAt=int(time.time() * 1000) + 600000)
            assert request(access, f'/access/{mode}/{action}', owner, form)['success']
            path = f'/access/can-{mode}?' + urlencode(dict(product=source, role=sender, target=destination))
            wait_for(lambda: request(access, path, machine)['allowed'] is enable, f'{mode} {action} projection')

        def same(label, rows):
            assert all(row == rows[0] for row in rows), 'response mismatch: ' + label

        def counts(name, events, pointers):
            database = DB if name == 'rattle' else 'oracle_' + name
            sql = f'SELECT (SELECT count(*) FROM {EVENTS}), (SELECT count(*) FROM {JOURNAL});\n'
            assert output([*s.psql, database], s.env, sql) == f'{events}|{pointers}', name

        for case, path, jwt, payload, expected in [
            ('anonymous', SEND, None, msg, 401), ('role', SEND, author, dict(msg, role='@EX'), 403),
            ('encoding', SEND, author, dict(msg, text='x\ufffd'), 400),
            ('forbidden send', SEND, author, msg, 403), ('forbidden read', foreign, author, None, 403),
        ]:
            same(case, [request(port, path, jwt, payload, expected) for port in hosts.values()])
        for name in hosts:
            counts(name, 0, 0)
        print('MATCH anonymous, identity, invalid text, denied send/read, zero events', flush=True)
        grant('write', target, True)
        grant('read', peer, True)
        same('foreign', [request(port, foreign, author) for port in hosts.values()])
        views, originals = [], {}
        for name, port in hosts.items():
            sent = request(port, SEND, author, msg)
            mid = sent['messageId']
            assert sent['success'] and uuid.UUID(mid).int and request(port, SEND, author, msg) == sent
            cursor = '/messages/read-cursor' + query
            assert request(port, cursor, reader)['lastReadAt'] is None
            def projected():
                page = request(port, '/messages/inbox' + query, reader)
                return page if page['messages'] else None
            inbox = wait_for(projected, 'inbox projection')
            row, = inbox['messages']
            assert (row['messageId'], row['product'], row['text'], row['from']) == (mid, source, msg['text'], sender)
            assert request(port, cursor, reader)['lastReadAt'] == inbox['readUpTo']
            empty = request(port, '/messages/inbox' + query, reader)
            assert empty['messages'] == [] and empty['readUpTo'] == inbox['readUpTo']
            for operation, jwt, data in [('attachments', author, attach), ('read', reader, seen)]:
                for _ in range(2):
                    result = request(port, f'/messages/{mid}/{operation}', jwt, data)
                    assert result['success'] and result['messageId'] == mid
            search = '/messages/search?' + urlencode({'product': source, 'from': sender, 'to': target, 'text': msg['text']})
            def complete():
                rows = request(port, search, author)
                return rows[0] if rows and rows[0]['readReceipts'] and rows[0]['attachments'] else None
            view = wait_for(complete, 'complete view')
            originals[name] = json.loads(json.dumps(view))
            assert view.pop('id') == mid and view['attachments'] == [attach['attachmentId']]
            receipt, = view['readReceipts']
            assert receipt.pop('moment') >= view.pop('timestamp')
            assert receipt == {'role': recipient, 'product': peer}
            views.append(view)
            counts(name, 3, 1)
            print(f'PASS {name}: grant, send, cursor, repeat inbox, attachment, read, search, retries → 3 events + 1 pointer', flush=True)
        same('normalized search view', views)
        grant('write', target, False)
        grant('read', peer, False)
        same('revoked send', [request(port, SEND, author, msg, 403) for port in hosts.values()])
        same('revoked read', [request(port, foreign, author, status=403) for port in hosts.values()])
        for name in hosts:
            counts(name, 3, 1)
        print('MATCH normalized search, revoke on same JWT and correlation token, unchanged event and pointer counts', flush=True)

        for name, port in hosts.items():
            conn = http.client.HTTPConnection(LOOP, port, timeout=8)
            try:
                conn.request('GET', '/metrics')
                res = conn.getresponse()
                assert res.status == 200 and res.getheader('Content-Type').startswith('text/plain'), name
                text = res.read().decode('utf-8')
            finally:
                conn.close()
            assert not any(item in text for item in (key, machine, author, reader, msg['correlationToken'], msg['text']))
            assert any(line.startswith('chat_service_info{') and 'service="chat-messages"' in line for line in text.splitlines())
            samples = [line for line in text.splitlines() if line.startswith('http_server_request_duration_seconds_')
                       and 'http_route="messages/send"' in line and 'http_request_method="POST"' in line
                       and 'http_response_status_code="200"' in line]
            count, = [line for line in samples if '_count{' in line]
            assert float(count.split('} ')[1].split()[0]) == 2, name
            for bound in ('0.1', '0.5'):
                assert any('_bucket{' in line and f'le="{bound}"' in line for line in samples), (name, bound)
            print(f'MATCH {name}: public metrics, service identity, send 200 count and dashboard buckets', flush=True)

        # Stop our writer, then import *only* the original domain events, without
        # parsing, repairing or rewriting the JSONB. No projections are copied.
        app.close()
        columns = '"Id","Version","CorrelationToken","BoundedContext","CommandName","SubjectName","ChangedValueObjectsJson","Result","CreatedAt"'
        for name in hosts:
            if name == 'rattle':
                continue
            source_db = [*s.psql, 'oracle_' + name]
            records = output(source_db, s.env, f'COPY (SELECT {columns} FROM {EVENTS} ORDER BY "Version") TO STDOUT;\n')
            assert len(records.splitlines()) == 3
            pointer = output(source_db, s.env, f'SELECT "Id" FROM {JOURNAL};\n')
            assert uuid.UUID(pointer).int
            assert s.sql('SELECT current_database()') == 'messages_sandbox'
            output([*s.psql, DB], s.env,
                   f'BEGIN; TRUNCATE {EVENTS}, {JOURNAL}, "ReadModel"."last_read", "ReadModel"."inbox", "ReadModel"."messages";\n'
                   f'COPY {EVENTS} ({columns}) FROM STDIN;\n{records}\n\\.\nCOMMIT;\n')
            counts('rattle', 3, 0)
            with s.api(secure=security):
                counts('rattle', 3, 1)
                rebuilt, = request(s.http, search, author)
                assert rebuilt == originals[name], f'{name} event replay: search changed'
                assert s.sql(f'SELECT "Id" FROM {JOURNAL}') == pointer
                assert request(s.http, cursor, reader)['lastReadAt'] == rebuilt['readReceipts'][0]['moment']
                assert request(s.http, '/messages/inbox' + query, reader)['messages'] == []
                read_path = f'/messages/{rebuilt["id"]}/read'
                assert request(s.http, read_path, reader, seen)['messageId'] == rebuilt['id']
                request(s.http, read_path, token('Other', recipient), dict(seen, addressee=recipient), 409)
                counts('rattle', 3, 1)
                extra = dict(attach, correlationToken=guid(), attachmentId=guid())
                assert request(s.http, f'/messages/{rebuilt["id"]}/attachments', author, extra)['success']
                wait_for(lambda: request(s.http, search, author)[0]['attachments'] ==
                         [attach['attachmentId'], extra['attachmentId']], 'append to imported stream')
                counts('rattle', 4, 1)
                context = 'IMessages' if name == 'dotnet' else 'Chat'
                assert s.sql(f'''SELECT count(*) FROM {EVENTS} WHERE "BoundedContext"='{context}' ''') == '4'
                after = output([*s.psql, DB], s.env, f'COPY (SELECT {columns} FROM {EVENTS} ORDER BY "Version" LIMIT 3) TO STDOUT;\n')
                assert after == records, 'original events changed'
                print(f'MATCH {name} → Rattle: exact view, pointer, cursor, receipt retry and append, original events unchanged', flush=True)


def main():
    if not __debug__:
        raise RuntimeError('Assertions required')
    cli = argparse.ArgumentParser(description=__doc__)
    existing = lambda path: Path(path).resolve(strict=True)
    cli.add_argument('binary', type=existing)
    cli.add_argument('--pg-bin', type=existing, required=True)
    cli.add_argument('--access', type=existing, required=True, help='trusted .NET AccessControl.Api.dll')
    cli.add_argument('--dotnet', type=existing, required=True, help='trusted .NET Messages.Api.dll')
    cli.add_argument('--rust', type=existing, help='optional trusted Chat.Rust Budget CQRS executable')
    args = cli.parse_args()
    tmp = Path(__file__).resolve().parents[1] / '.tools'
    tmp.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='interop-', dir=tmp) as folder:
        s = Stand(args.binary, args.pg_bin, Path(folder))
        with s.cluster():
            compare(s, args)


if __name__ == '__main__':
    main()
