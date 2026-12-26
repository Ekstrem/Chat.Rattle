"""Inbox delivery invariants. Use only a fresh Stand with synthetic messages."""
from concurrent.futures import ThreadPoolExecutor
import subprocess
import time

from live import CURSOR, EVENTS, INBOX, JOURNAL, SEND, VIEWS, guid, wait_for

ROWS = '"ReadModel"."inbox"'
MARKS = '"ReadModel"."last_read"'


def send(s, text, to='@QA@Beta'):
    result = s.call(SEND, dict(correlationToken=guid(), product='Alpha', role='@BE', to=to, text=text))
    assert result['success']
    return result['messageId']


def concurrent_reads(s):
    with s.api():
        env = dict(s.env, MESSAGES_PG_PORT=str(s.port), MESSAGES_LOCAL_TOKEN=s.token, PGPASSWORD=s.password)
        second = subprocess.run([s.exe, '--local-budget'], env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=8)
        assert second.returncode == 1 and not second.stdout and b'Budget writer unavailable' in second.stderr
        print('PASS second Budget writer refused on the same sandbox database', flush=True)
        mid = send(s, 'one page', '@QA@Beta + @Dev@Beta')
        wait_for(lambda: s.call('/messages/recent')['messages'], 'first message')
        s.sql(f'REVOKE INSERT ON {MARKS} FROM messages_app')
        try:
            s.call(INBOX, status=500)
        finally:
            s.sql(f'GRANT INSERT ON {MARKS} TO messages_app')
        assert s.call(CURSOR)['lastReadAt'] is None
        # Both sockets reach PostgreSQL before either may commit the marker.
        # A non-transactional SELECT followed by an upsert returns the page twice.
        with ThreadPoolExecutor(2) as pool:
            with s.lock(MARKS):
                pending = [pool.submit(s.call, INBOX) for _ in range(2)]
                wait_for(lambda: s.sql("SELECT count(*) FROM pg_stat_activity WHERE usename='messages_app' "
                                       "AND datname=current_database() AND wait_event_type='Lock'") == '2', 'two readers')
                assert s.call(CURSOR)['lastReadAt'] is None
            pages = sorted([task.result(timeout=6) for task in pending], key=lambda page: len(page['messages']))
        assert [len(page['messages']) for page in pages] == [0, 1], 'both readers consumed the same page'
        empty, full = pages
        assert full['since'] is None and full['messages'][0]['messageId'] == mid
        assert empty['since'] == empty['readUpTo'] == full['readUpTo'] == s.call(CURSOR)['lastReadAt']
        assert empty['storeVersion'] == full['storeVersion'] == full['readUpTo']
        assert not s.call(INBOX)['messages']
        print('PASS cursor rollback then two consumers: one page, one empty response and one committed cursor', flush=True)
        return mid


def partial_recovery(s, mid):
    with s.api():
        s.call(f'/messages/{mid}/read', dict(correlationToken=guid(), addressee='@QA@Beta'))
        view = wait_for(lambda: s.call('/messages/search')[0]['readReceipts'], 'receipt')
        moment = view[0]['moment']
        assert s.call(CURSOR)['lastReadAt'] == moment
        unread = send(s, 'not yet read')
        wait_for(lambda: len(s.call('/messages/recent')['messages']) == 2, 'second projection')

    def snapshot(table):
        return s.sql(f'SELECT jsonb_agg(r ORDER BY "Id") FROM {table} r')

    before = [snapshot(table) for table in (EVENTS, JOURNAL, VIEWS, ROWS, MARKS)]
    # Keep every parent at its latest version. Lose one receipt-backed cursor,
    # one read and one unread delivery, but not the other recipient's delivery.
    s.sql(f'''DELETE FROM {MARKS} WHERE "Role"='@QA'; DELETE FROM {ROWS} WHERE "Role"='@QA' ''')
    assert s.sql(f'SELECT count(*) FROM {ROWS}') == '1'
    with s.api():
        assert [snapshot(table) for table in (EVENTS, JOURNAL, VIEWS, ROWS, MARKS)] == before, 'partial replay mismatch'
        assert s.call(CURSOR)['lastReadAt'] == moment
        assert [r['messageId'] for r in s.call(INBOX)['messages']] == [unread]
        assert [r['messageId'] for r in s.call(INBOX.replace('%40QA', '%40Dev'))['messages']] == [mid]
        versions = f'''SELECT string_agg(xmin::text,',' ORDER BY "Id") FROM {ROWS}'''
        stable = s.sql(versions)
    with s.api():
        assert s.sql(versions) == stable
        assert not s.call(INBOX)['messages'] and not s.call(INBOX.replace('%40QA', '%40Dev'))['messages']
    print('PASS repair missing deliveries and receipt cursor without rewriting intact rows or redelivering', flush=True)


def projection_gap(s):
    with s.api():
        prior = s.call(CURSOR)['lastReadAt']
        # The first commit succeeds but its projection remains broken until
        # the trigger is removed. Later commits must not jump over the gap.
        s.sql(f'''CREATE FUNCTION fail_one() RETURNS trigger LANGUAGE plpgsql AS $$
                  BEGIN RAISE EXCEPTION 'fixture projection unavailable'; END; $$;
                  CREATE TRIGGER first_missing BEFORE INSERT ON {VIEWS}
                  FOR EACH ROW WHEN (NEW."Text"='gap') EXECUTE FUNCTION fail_one()''')
        try:
            first = send(s, 'gap')
            second = send(s, 'later')

            def observed():
                metrics = s.call('/metrics', raw=True)[1]
                dirty = next(int(line.split()[1]) for line in metrics.splitlines() if line.startswith('chat_recovery_pending '))
                return dirty >= 2 or s.call('/messages/search?text=later')

            wait_for(observed, 'two projection outcomes')
            page = s.call(INBOX)
            assert page['messages'] == [] and page['readUpTo'] == prior, 'cursor jumped over a missing projection'
        finally:
            s.sql(f'DROP TRIGGER first_missing ON {VIEWS}; DROP FUNCTION fail_one()')
        wait_for(lambda: s.call('/messages/search?text=later'), 'ordered recovery', timeout=18)
        page = s.call(INBOX)
        assert [r['messageId'] for r in page['messages']] == [first, second]
        assert page['since'] == prior and page['readUpTo'] == page['storeVersion']
        assert not s.call(INBOX)['messages']
        print('PASS projection failure: later commits wait behind the gap, both delivered after repair', flush=True)


def broadcast(s):
    with s.api():
        roles = ['/messages/inbox?product=Group&role=%40' + name for name in ('One', 'Two')]
        assert s.call(roles[0]) == dict(role='@One', product='Group', since=None, messages=[], readUpTo=0, storeVersion=0)
        mid = send(s, 'broadcast', 'ALL@Group')
        wait_for(lambda: s.call('/messages/search?text=broadcast'), 'broadcast projection')
        first = s.call(roles[0])
        assert [row['messageId'] for row in first['messages']] == [mid]
        assert s.call(roles[1].replace('inbox', 'read-cursor'))['lastReadAt'] is None
        s.call(f'/messages/{mid}/read', dict(correlationToken=guid(), addressee='@Two@Group'))
        receipt = wait_for(lambda: s.call('/messages/search?text=broadcast')[0]['readReceipts'], 'broadcast receipt')
        second = s.call(roles[1])
        assert second['since'] == second['readUpTo'] == receipt[0]['moment'] > first['readUpTo']
        assert second['storeVersion'] == first['storeVersion'] and not second['messages']
        assert s.call(roles[0])['since'] == first['readUpTo']
        print('PASS ALL marker: independent role cursors, explicit receipt advances only its owner, original watermark', flush=True)


def tied_history(s):
    # An offline fixture: import two streams with the same SendMessage time,
    # then run with a wall clock behind both. Do not edit the live writer.
    ahead = int(time.time() * 1000) + 3600000
    with s.api():
        ids = [send(s, 'tied ' + str(i), '@Tie@Gamma') for i in range(2)]
        wait_for(lambda: len(s.call('/messages/search?text=tied')) == 2, 'tie fixture')
    keys = ','.join(f"'{mid}'" for mid in ids)
    s.sql(f'''UPDATE {EVENTS} e SET "Version"={ahead}, "ChangedValueObjectsJson"=(
                  SELECT jsonb_agg(CASE WHEN item->>'key'='Root' THEN
                      jsonb_set(item, '{{payload,timestamp}}', '{ahead}'::jsonb) ELSE item END ORDER BY pos)
                  FROM jsonb_array_elements(e."ChangedValueObjectsJson") WITH ORDINALITY AS v(item,pos))
              WHERE "Id" IN ({keys}); DELETE FROM {VIEWS} WHERE "Id" IN ({keys});
              DELETE FROM {ROWS} WHERE "MessageId" IN ({keys});
              DELETE FROM {JOURNAL} WHERE ("Payload"->>'messageId')::uuid IN ({keys})''')
    path = '/messages/inbox?product=Gamma&role=%40Tie'
    with s.api():
        page = s.call(path)
        assert sorted(row['messageId'] for row in page['messages']) == sorted(ids)
        assert page['storeVersion'] == page['readUpTo'] == ahead and not s.call(path)['messages']
        with ThreadPoolExecutor(8) as pool:
            delivered = list(pool.map(lambda i: send(s, 'tick ' + str(i), '@Tie@Gamma'), range(8)))
        wait_for(lambda: len(s.call('/messages/search?text=tick')) == 8, 'concurrent messages')
        page = s.call(path)
        assert sorted(row['messageId'] for row in page['messages']) == sorted(delivered), 'clock rollback hid new messages'
        stamps = [row['timestamp'] for row in page['messages']]
        assert len(set(stamps)) == 8 and min(stamps) > ahead and sorted(stamps) == stamps
        assert page['since'] == ahead and page['readUpTo'] == max(stamps) == page['storeVersion']
        assert not s.call(path)['messages']
    with s.api():
        assert not s.call(path)['messages']
        new = send(s, 'after restart', '@Tie@Gamma')
        wait_for(lambda: s.call('/messages/search?text=after'), 'post-restart message')
        page = s.call(path)
        assert [row['messageId'] for row in page['messages']] == [new] and page['readUpTo'] > max(stamps)
    print('PASS equal historical timestamps, clock rollback, 8 concurrent sends and monotone restart', flush=True)


def uncertain_commit(s):
    # Distinguish an unavailable confirmation from a failed event INSERT.
    # No later writer or startup replay may mask a lost repair signal.
    token = guid()
    msg = dict(correlationToken=token, product='Alpha', role='@BE', to='@Solo@Beta', text='uncertain commit')
    ids = f'''SELECT "Id" FROM {EVENTS} WHERE "CorrelationToken"='{token}' '''
    pointers = f'''SELECT count(*) FROM {JOURNAL} WHERE "Payload"->>'correlationId'='{token}' '''
    inbox = '/messages/inbox?product=Beta&role=%40Solo'
    with s.api(), ThreadPoolExecutor(1) as pool:
        s.sql(f'''CREATE FUNCTION fail_append() RETURNS trigger LANGUAGE plpgsql AS $$
                  BEGIN RAISE EXCEPTION 'fixture journal unavailable'; END; $$;
                  CREATE TRIGGER offline BEFORE INSERT ON {JOURNAL}
                  FOR EACH ROW EXECUTE FUNCTION fail_append()''')
        try:
            with s.lock(JOURNAL):
                result = pool.submit(s.call, SEND, msg, status=500, raw=True)
                mid = wait_for(lambda: s.sql(ids), 'durable send before journal')
                wait_for(lambda: s.sql("SELECT count(*) FROM pg_stat_activity WHERE usename='messages_app' "
                                       "AND datname=current_database() AND wait_event_type='Lock' "
                                       "AND query LIKE '%integration_events%'") == '1', 'journal barrier')
                # The primary commit is visible, but the application will be
                # unable to confirm its outcome when the journal fails.
                s.sql(f'REVOKE SELECT ON {EVENTS} FROM messages_app')
                assert not result.done()
            headers, _ = result.result(timeout=8)
            assert headers['X-Correlation-Id'] == token and s.sql(pointers) == '0'
            assert not s.call(inbox)['messages']
        finally:
            s.sql(f'''DROP TRIGGER offline ON {JOURNAL}; DROP FUNCTION fail_append();
                      GRANT SELECT ON {EVENTS} TO messages_app''')
        wait_for(lambda: s.sql(pointers) == '1', 'unconfirmed commit must schedule its own repair', timeout=18)
        page = wait_for(lambda: s.call(inbox)['messages'], 'unconfirmed delivery')
        assert [row['messageId'] for row in page] == [mid]
        assert s.call(SEND, msg)['messageId'] == mid and s.sql(ids) == mid and s.sql(pointers) == '1'
        assert not s.call(inbox)['messages']
        print('PASS journal and confirmation unavailable after COMMIT: 500, autonomous repair, one delivery and safe retry', flush=True)


def exercise_inbox(s):
    mid = concurrent_reads(s)
    partial_recovery(s, mid)
    projection_gap(s)
    broadcast(s)
    tied_history(s)
    uncertain_commit(s)
