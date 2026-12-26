"""Secure Budget acceptance on live.py's second, empty, disposable stand."""
import base64
from contextlib import contextmanager, ExitStack
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import secrets
import socket
import subprocess
import threading
import time
from urllib.parse import parse_qs
import uuid


def _jwt(key, claims, algorithm='HS256'):
    def b64(data):
        return base64.urlsafe_b64encode(data).rstrip(b'=')

    signed = b64(json.dumps(dict(alg=algorithm, typ='JWT')).encode()) + b'.' + b64(json.dumps(claims).encode())
    return (signed + b'.' + b64(hmac.digest(key.encode(), signed, 'sha256'))).decode('ascii')


def _handler(machine, agents, calls, grants, failure):

    class Access(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, *args):
            pass  # Never log requests, even on failure.

        def do_GET(self):
            path, _, query = self.path.partition('?')
            args = parse_qs(query, keep_blank_values=True)
            if (self.headers.get_all('Authorization') != ['Bearer ' + machine]
                    or any(jwt in self.path or jwt in str(self.headers) for jwt in agents)
                    or self.headers.get('Content-Length', '0') != '0' or 'Transfer-Encoding' in self.headers
                    or path not in ('/access/can-write', '/access/can-read')
                    or set(args) != {'product', 'role', 'target'} or any(len(v) != 1 for v in args.values())):
                calls.append(None)  # A bad machine request must fail even in a denial test.
                self.send_error(401)
                return
            request = (path, args['product'][0], args['role'][0], args['target'][0])
            calls.append(request)
            allowed = request in grants
            verdict = dict(allowed=allowed, reason='' if allowed else 'not granted', escalationRole='@LM')
            status, data = failure() or (200, json.dumps(verdict).encode())
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            if allowed and path == '/access/can-read':
                self.send_header('Transfer-Encoding', 'chunked')
                data = b''.join(b'%x\r\n%s\r\n' % (len(c), c) for c in (data[:5], data[5:])) + b'0\r\n\r\n'
            else:
                self.send_header('Content-Length', str(len(data)))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(data)
    return Access


def _start_peer(stack, machine, key, handler):
    from live import LOOP
    peer = stack.enter_context(ThreadingHTTPServer((LOOP, 0), handler))
    worker = threading.Thread(target=peer.serve_forever, daemon=True)
    worker.start()
    stack.callback(worker.join)
    stack.callback(peer.shutdown)
    return {'MESSAGES_JWT_KEY': key, 'MESSAGES_ACCESS_PORT': str(peer.server_port), 'MESSAGES_ACCESS_TOKEN': machine}


@contextmanager
def demo_session(s):
    key, machine = secrets.token_urlsafe(36), secrets.token_urlsafe(36)
    target = ('/access/can-write', 'Alpha', '@BE', '@QA@Beta')
    grants, calls = {target}, []

    def request(path, body=None, reader=False):
        claims = dict(iss='chat', aud='chat', kind='agent', exp=int(time.time()) + 300,
                      product='Beta' if reader else 'Alpha', role='@QA' if reader else '@BE')
        status, _, text = s.exchange(path, body, {'Authorization': 'Bearer ' + _jwt(key, claims)})
        calls.clear()
        return status, json.loads(text) if text else None

    def set_grant(allowed):
        (grants.add if allowed else grants.discard)(target)

    with ExitStack() as stack:
        config = _start_peer(stack, machine, key, _handler(machine, (), calls, grants, lambda: None))
        with s.api(secure=config):
            yield request, set_grant


def exercise_secure(s):
    from live import CURSOR, EVENTS, INBOX, JOURNAL, LOOP, SEND, VIEWS, guid, wait_for

    key, machine = secrets.token_urlsafe(36), secrets.token_urlsafe(36)
    claims = dict(iss='chat', aud='chat', exp=int(time.time()) + 600, product='Alpha', role='@BE', kind='agent')
    user = _jwt(key, claims)
    recipient = _jwt(key, dict(claims, product='Beta', role='@QA'))
    service = _jwt(key, dict(claims, role='@service', kind='service'))
    calls, grants = [], set()
    fault = None

    def call(path, body=None, status=200, *, token=user, acl=(), headers=None):
        supplied = {'Authorization': 'Bearer ' + token} if token else headers
        _, data = s.call(path, body, status=status, auth=False, headers=supplied, raw=True)
        assert calls == list(acl), f'{path}: wrong AccessControl requests or credentials'
        calls.clear()
        assert not any(value in data for value in (key, machine, token) if value)
        if status == 401 or path.startswith('/notifications/stream'):
            assert data == ''
        return json.loads(data) if data else None

    def totals(events, pointers, views):
        sql = ', '.join(f'(SELECT count(*) FROM {table})' for table in (EVENTS, JOURNAL, VIEWS))
        assert s.sql('SELECT ' + sql) == f'{events}|{pointers}|{views}'

    with ExitStack() as access:
        handler = _handler(machine, (user, recipient, service), calls, grants, lambda: fault)
        config = _start_peer(access, machine, key, handler)
        # Reject incomplete and mixed profiles before opening any database or socket.
        for mode, patch in [('--secure-budget', {'MESSAGES_JWT_KEY': 'short'}),
                            ('--secure-budget', {'MESSAGES_LOCAL_TOKEN': s.token}),
                            ('--secure-budget', {'MESSAGES_ACCESS_TOKEN': key}),
                            ('--secure-budget', {'MESSAGES_ACCESS_PORT': '0'}),
                            ('--local-budget', {'MESSAGES_LOCAL_TOKEN': s.token})]:
            env = {**s.env, **config, **patch}
            p = subprocess.run([s.exe, mode], env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
            assert p.returncode == 1 and not p.stdout and b'Messages: ' in p.stderr and b'cluster port' not in p.stderr
            assert not any(v.encode() in p.stderr for v in (key, machine, s.token))
        print('PASS reject invalid or mixed credentials at startup, no fallback or secret echo', flush=True)
        with s.api(secure=config):
            totals(0, 0, 0)
            recent = '/messages/recent'
            stream = '/notifications/stream?product=Beta'
            msg = dict(product='Alpha', role='@be', text='secure fixture', correlationToken=guid(),
                       to='@Local + @local@Alpha + @QA@Beta + @qa@beta + ALL@Gamma')
            for path in (recent, INBOX, CURSOR, '/messages/search', '/messages/last-timestamp', stream):
                call(path, status=401, token=None)
            call(recent, status=401, token=None, headers={'X-Chat-Product': 'Alpha', 'X-Chat-Role': '@BE'})
            call(SEND, msg, 401, token=None)
            # A POST body can still be in flight when the bearer is rejected.
            # Wait for the first byte to ensure the server did not wait for the body.
            with socket.create_connection((LOOP, s.http), timeout=3) as sock:
                sock.sendall(b'POST /messages/send HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n')
                with sock.makefile('rb') as response:
                    assert response.read(1) == b'H'
                    sock.sendall(b'{}')
                    sock.shutdown(socket.SHUT_WR)
                    wire = b'H' + response.read()
                    assert wire.startswith(b'HTTP/1.1 401 ') and b'WWW-Authenticate: Bearer\r\n' in wire
                    assert wire.endswith(b'Content-Length: 0\r\n\r\n')
            for action in ('read', 'attachments'):
                call(f'/messages/{guid()}/{action}', {}, 401, token=None)
                path = f'/messages/not-a-uuid/{action}'
                call(path, {}, 401, token=None)
                assert call(path, {}, 404) is None
            call(recent, status=401, token=machine)
            call(recent, status=401, token=s.token)  # No fallback to the demo bearer.
            call(recent, status=401, token=_jwt(key, claims, algorithm='HS512'))
            call(recent, status=401, token=_jwt(secrets.token_urlsafe(36), claims))
            for name in ('iss', 'aud', 'exp', 'product', 'role'):
                missing = dict(claims, sub='@BE')
                del missing[name]
                call(recent, status=401, token=_jwt(key, missing))
            now = int(time.time())
            for patch in (dict(iss='other'), dict(aud='other'), dict(exp=now - 120), dict(nbf=now + 120),
                          dict(nbf=now + 10, exp=now + 5), dict(role=' '), dict(product=' ')):
                call(recent, status=401, token=_jwt(key, dict(claims, **patch)))
            now = int(time.time())
            for patch in (dict(exp=now - 5), dict(nbf=now + 5), dict(aud=['other', 'chat'], role=['@BE', '@LM'])):
                assert call(recent, token=_jwt(key, dict(claims, **patch)))['product'] == 'Alpha'
            call(SEND, dict(msg, role='@LM'), 403)
            call(SEND, dict(msg, product='Beta'), 403)
            call(SEND, dict(msg, role='@service'), 403, token=service)
            nil = str(uuid.UUID(int=0))
            utf8 = 'text: невалидный UTF-8 (обнаружен U+FFFD)'
            control = r'text: управляющие символы запрещены (кроме \n, \r, \t)'
            for text, token, reason in [('a\ufffdb', guid(), utf8), ('a\0b', guid(), control),
                                        ('a\0\ufffdb', guid(), utf8),
                                        ('a\ufffdb', nil, 'correlationToken: обязателен и не может быть пустым')]:
                error = call(SEND, dict(msg, role='@LM', text=text, correlationToken=token), 400)
                assert error == dict(success=False, messageId=nil, reasons=[reason])
            totals(0, 0, 0)
            print('PASS secure JWT, empty 401, identity and validation before AccessControl', flush=True)

            write = '/access/can-write'
            local, qa, broadcast = [(write, 'Alpha', '@BE', t) for t in ('@Local@Alpha', '@QA@Beta', 'Gamma')]
            grants.update((local, broadcast))
            denied = dict(reasons=['not granted'], escalationRole='@LM')
            assert call(SEND, msg, 403, acl=(local, qa)) == denied
            totals(0, 0, 0)
            grants.add(qa)
            sent = call(SEND, msg, acl=(local, qa, broadcast))
            assert sent['success'] and uuid.UUID(sent['messageId']).int
            correlation = msg['correlationToken']
            assert s.sql(f'''SELECT "SubjectName" FROM {EVENTS} WHERE "CorrelationToken"='{correlation}' ''') == '@BE'
            targets = s.sql(f'''SELECT "Payload"->>'to' FROM {JOURNAL}
                                WHERE "Payload"->>'correlationId'='{correlation}' ORDER BY "Sequence"''')
            assert targets.splitlines() == ['@Local@Alpha', '@QA@Beta', 'ALL@Gamma']
            grants.remove(qa)
            assert call(SEND, msg, 403, acl=(local, qa)) == denied  # same JWT and committed correlation token
            wait_for(lambda: call(recent)['messages'], 'secure projection')
            totals(1, 3, 1)
            print('PASS ordered unique targets, deny second, grant, verified subject, revoke on retry', flush=True)

            other = (write, 'Beta', '@QA', '@Ops@Beta')
            grants.add(other)
            reply = call(SEND, dict(msg, product='Beta', role='@QA', to='@Ops', correlationToken=guid()),
                         token=recipient, acl=(other,))
            assert reply['success']
            wait_for(lambda: len(call(recent, token=service)['messages']) == 2, 'second product projection')
            for query in ('', '?product=%20%09'):
                own = call(recent + query)
                assert own['product'] == 'Alpha' and [m['messageId'] for m in own['messages']] == [sent['messageId']]
                both = call(recent + query, token=service)
                assert both.get('product') is None and {m['product'] for m in both['messages']} == {'Alpha', 'Beta'}
            read = ('/access/can-read', 'Alpha', '@BE', 'Beta')
            target = recent + '?limit=5&product=Beta'
            grants.add(read)
            page = call(target, acl=(read,))
            assert page['product'] == 'Beta' and [m['messageId'] for m in page['messages']] == [reply['messageId']]
            call(stream, status=403)  # even with a cross-product read grant
            grants.remove(read)
            call(target, status=403, acl=(read,))
            assert call(target, token=service) == page
            call(INBOX, status=403, token=service)
            call('/messages/inbox?role=%40service&product=Alpha', status=403, token=service)
            call(INBOX, status=403)
            call(CURSOR, status=403)
            assert call(CURSOR, token=service)['lastReadAt'] is None
            inbox = call(INBOX, token=recipient)
            assert [m['messageId'] for m in inbox['messages']] == [sent['messageId']]
            assert call(CURSOR, token=service)['lastReadAt'] == inbox['readUpTo']
            print('PASS scoped recent, can-read revoke, service cursor only, empty foreign SSE 403', flush=True)
            alias = _jwt(key, dict(claims, product='Gamma', role='@Ops'))
            endpoint = '/messages/inbox?product=Gamma&role=%40'
            first = call(endpoint + 'Ops', token=alias)
            assert [m['messageId'] for m in first['messages']] == [sent['messageId']]
            again = call(endpoint + 'ops', token=alias)
            assert again['messages'] == [] and again['role'] == '@Ops' and again['since'] == first['readUpTo']
            marker = call(endpoint.replace('inbox', 'read-cursor') + 'OPS', token=alias)
            assert marker == dict(product='Gamma', role='@Ops', lastReadAt=first['readUpTo'])
            print('PASS one signed role, one inbox cursor regardless of URL casing', flush=True)

            same_role = _jwt(key, dict(claims, product='Beta'))
            foreign = (write, 'Beta', '@BE', '@Ops@Beta')
            grants.add(foreign)
            call(SEND, dict(msg, to='@Ops', product='Beta'), 409, token=same_role, acl=(foreign,))
            add = f'/messages/{sent["messageId"]}/attachments'
            receipt = f'/messages/{sent["messageId"]}/read'
            attachment = dict(role='@be', attachmentId=guid(), correlationToken=guid())
            seen = dict(addressee='@qa', correlationToken=guid())
            call(add, attachment, 403, token=recipient)
            call(receipt, seen, 403)
            call(receipt, dict(seen, addressee='@QA@Alpha'), 403, token=recipient)
            call(receipt, dict(seen, addressee='@QA@'), 400, token=recipient)
            totals(2, 4, 2)
            assert call(add, attachment)['success']
            assert call(receipt, seen, token=recipient)['success']
            for record, actor in ((attachment, '@BE'), (seen, '@QA')):
                assert s.sql(f'''SELECT "SubjectName" FROM {EVENTS} WHERE "CorrelationToken"='{record["correlationToken"]}' ''') == actor
            search = '/messages/search?text=secure'
            wait_for(lambda: call(search)[0]['readReceipts'], 'verified receipt projection')
            rows = call(search)
            assert len(rows) == 1 and rows[0]['role'] == '@BE' and rows[0]['attachments'] == [attachment['attachmentId']]
            r, = rows[0]['readReceipts']
            assert (r['role'], r['product']) == ('@QA', 'Beta')
            call(search + '&product=Beta', status=403, acl=(read,))
            assert len(call(search, token=_jwt(key, dict(claims, role='@LM')))) == 2
            print('PASS token product ownership, verified attachment and reader, search scope and LM', flush=True)

            for fault in ((200, b'{"allowed":"true"}'), (200, b'{"allowed":true'), (503, b'{"allowed":true}'),
                          (302, b'{"allowed":true}'), (200, b'{"allowed":true,"allowed":false}'),
                          (200, json.dumps(dict(allowed=False, reason=machine, escalationRole=machine)).encode())):
                call(SEND, dict(msg, to='@Local', correlationToken=guid()), 403, acl=(local,))
            access.close()  # Stop and close the listener while the secure process is still running.
            call(SEND, dict(msg, to='@Local', correlationToken=guid()), 403)
            call(target, status=403)
            totals(4, 4, 2)
            print('PASS invalid and unavailable verdicts fail closed, no extra events or publication', flush=True)

            call('/metrics/', status=401, token=None)
            call('/unregistered/' + correlation, status=404)
            headers, metrics = s.call('/metrics', raw=True, auth=False)
            assert headers['Content-Type'] == 'text/plain; charset=utf-8; version=0.0.4'
            assert '# TYPE http_server_request_duration_seconds histogram\n' in metrics
            assert not any(v in metrics for v in (key, machine, user, recipient, service, s.token, correlation,
                                                  sent['messageId'], 'Alpha', 'Beta', 'not-a-uuid', 'unregistered', msg['text']))
            for route, verb, status, expected in (
                ('messages/send', 'POST', 200, 2), ('messages/send', 'POST', 409, 1),
                ('messages/{id}/attachments', 'POST', 404, 1), ('messages/recent', 'GET', 401, None),
                ('notifications/stream', 'GET', 401, 1), ('notifications/stream', 'GET', 403, 1),
            ):
                labels = f'http_route="{route}",http_request_method="{verb}",http_response_status_code="{status}"'
                prefix = 'http_server_request_duration_seconds_'
                def values(name):
                    return [line for line in metrics.splitlines() if line.startswith(prefix + name + '{' + labels)]
                count, = values('count')
                n = int(count.split()[-1])
                assert n > 0 and (expected is None or n == expected), (route, verb, status, n)
                total, = values('sum')
                assert float(total.split()[-1]) >= 0
                buckets = values('bucket')
                numbers = [int(line.split()[-1]) for line in buckets]
                assert len(numbers) == 15 and sorted(numbers) == numbers and numbers[-1] == n
                assert all(f'le="{bound}"' in buckets[i] for i, bound in [(5, '0.1'), (7, '0.5'), (14, '+Inf')])
            print('PASS anonymous loopback metrics: fixed route templates, early 401, SSE headers, cumulative buckets, no request data', flush=True)
