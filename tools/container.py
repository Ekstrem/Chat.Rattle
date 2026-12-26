"""Smoke a local runtime image on a disposable Linux host with PostgreSQL 16."""
import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from live import CURSOR, INBOX, SEND, Stand, available_port, demo, guid, wait_for
from protected import demo_session


class ImageStand(Stand):
    def docker(self, *args, **env):
        # Neither the runner's Docker context nor the cluster owner's password.
        return subprocess.run(['docker', *args], env=dict(PATH=self.env['PATH'], HOME=str(self.folder), **env),
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              encoding='utf-8', timeout=30, check=True).stdout.strip()

    def check_image(self):
        fields = '[{{json .Config.User}},{{json .Config.Entrypoint}},{{json .Config.Cmd}}]'
        config = self.docker('image', 'inspect', '--format', fields, '--', self.exe)
        assert json.loads(config) == ['65532:65532', ['/usr/local/bin/messages_api'], ['--secure-budget']]

    @contextmanager
    def api(self, secure):
        assert set(secure) == {'MESSAGES_JWT_KEY', 'MESSAGES_ACCESS_PORT', 'MESSAGES_ACCESS_TOKEN'}
        self.http = available_port()
        env = dict(secure, MESSAGES_HTTP_PORT=str(self.http), MESSAGES_PG_PORT=str(self.port),
                   MESSAGES_PG_SOCKET='/run', PGPASSWORD=self.password)
        # Mount a single SCRAM-protected socket, never the cluster or runner home.
        socket = Path(self.env['MESSAGES_PG_SOCKET']) / f'.s.PGSQL.{self.port}'
        assert socket.is_socket()
        mount = f'type=bind,src={socket},dst=/run/{socket.name},readonly'
        flags = [arg for name in env for arg in ('-e', name)]
        # Own the full ID before starting. Never override USER, ENTRYPOINT or CMD.
        cid = self.docker('create', '--pull=never', '--network', 'host', '--init', '--read-only', '--cap-drop=ALL',
                          '--security-opt=no-new-privileges', '--log-driver=none', '--mount', mount, *flags, '--', self.exe, **env)
        if not re.fullmatch('[0-9a-f]{64}', cid):
            raise RuntimeError('Invalid Docker container ID')
        try:
            self.docker('start', cid)

            def ready():
                try:
                    return self.call('/hc', auth=False) == 'ok'
                except ConnectionRefusedError:
                    if self.docker('inspect', '--format', '{{.State.Running}}', cid) != 'true':
                        raise RuntimeError('Messages container exited before readiness')
                    return False

            wait_for(ready, 'container startup', 30)
            assert self.call('/health', auth=False)['status'] == 'ok'
            yield
        finally:
            self.docker('rm', '-f', cid)


def smoke(s):
    msg = dict(product='Alpha', role='@BE', to='@QA@Beta', text='runtime smoke', correlationToken=guid())

    def check_replay(request):
        assert request(SEND, msg) == (200, sent)
        assert request(CURSOR, reader=True) == (200, cursor)
        status, page = request(INBOX, reader=True)
        assert status == 200 and page['messages'] == [] and page['since'] == cursor['lastReadAt']

    with demo_session(s) as (request, set_grant):
        s.call(SEND, msg, status=401, auth=False)
        set_grant(False)
        assert request(SEND, msg)[0] == 403
        set_grant(True)
        status, sent = request(SEND, msg)
        assert status == 200 and sent['success']

        def projected():
            status, recent = request('/messages/recent')
            assert status == 200
            return any(row['messageId'] == sent['messageId'] for row in recent['messages'])

        wait_for(projected, 'message projection')
        status, page = request(INBOX, reader=True)
        assert status == 200 and page['readUpTo'] == page['storeVersion'] > 0
        row, = page['messages']
        assert row['messageId'] == sent['messageId'] and row['text'] == msg['text']
        cursor = dict(product='Beta', role='@QA', lastReadAt=page['readUpTo'])
        check_replay(request)
        print('PASS runtime health, 401, deny, allow, projection, delivery and retry', flush=True)
    with demo_session(s) as (request, _):
        check_replay(request)
    print('PASS new container, same database: original send result and saved cursor', flush=True)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('image')
    cli.add_argument('--pg-bin', type=Path, required=True)
    cli.add_argument('--demo', action='store_true', help='interactive client instead of smoke checks')
    args = cli.parse_args()
    if not __debug__ or sys.platform != 'linux' or sys.version_info < (3, 12):
        cli.error('Linux and Python 3.12+ with assertions required')
    with tempfile.TemporaryDirectory(prefix='messages-image-') as folder:
        stand = ImageStand(args.image, args.pg_bin.resolve(strict=True), Path(folder))
        stand.check_image()
        with stand.cluster():
            (demo if args.demo else smoke)(stand)


if __name__ == '__main__':
    main()
