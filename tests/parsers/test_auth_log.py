import json
from datetime import timezone

import pytest

from app.parsers.auth_log import AuthLogFormatError, AuthLogParser, AuthLogRowLimitError


def test_csv_aliases_and_defaults():
    parsed = AuthLogParser(10).parse_csv(
        'time,user,ip,status\n2026-01-01T00:00:00,alice,203.0.113.1,OK\n'
    )
    event = parsed.events[0]
    assert event.timestamp.tzinfo == timezone.utc
    assert event.result == 'success'
    assert (event.hostname, event.service, event.source_port, event.protocol) == (
        'imported', 'auth-import', 22, 'password'
    )
    assert not event.invalid_user


@pytest.mark.parametrize('wrapped', [False, True])
def test_json_partial_import_and_aliases(wrapped):
    good = {'timestamp': '2026-01-01T00:00:00+02:00', 'user': 'alice',
            'src_ip': '203.0.113.1', 'outcome': 'Denied'}
    rows = [good, {**good, 'src_ip': 'bad'}, {**good, 'timestamp': 'bad'},
            {**good, 'outcome': 'bad'}, {k: v for k, v in good.items() if k != 'user'}]
    parsed = AuthLogParser(10).parse_json(json.dumps({'events': rows} if wrapped else rows))
    assert len(parsed.events) == 1
    assert parsed.rows_received == 5
    assert parsed.rows_rejected == 4
    assert [e['row'] for e in parsed.row_errors] == [2, 3, 4, 5]
    assert [e['error'] for e in parsed.row_errors] == [
        'invalid source_ip', 'invalid timestamp', 'invalid result', 'missing username'
    ]


def test_errors_are_bounded_and_large_fields_rejected():
    row = {'timestamp': '2026-01-01', 'username': 'x' * 257,
           'source_ip': '203.0.113.1', 'result': 'failure'}
    parsed = AuthLogParser(30).parse_json(json.dumps([row] * 25))
    assert parsed.rows_rejected == 25
    assert len(parsed.row_errors) == 20
    assert 'exceeds' in parsed.row_errors[0]['error']


@pytest.mark.parametrize(('method', 'data'), [
    ('parse_csv', 'timestamp,user,ip\n'),
    ('parse_csv', 'timestamp,user,ip,status\n"unclosed'),
    ('parse_json', '{'), ('parse_json', '{}'),
])
def test_bad_structure(method, data):
    with pytest.raises(AuthLogFormatError):
        getattr(AuthLogParser(10), method)(data)


@pytest.mark.parametrize(('method', 'data'), [
    ('parse_csv', 'timestamp,user,ip,status\na,b,c,d\ne,f,g,h\n'),
    ('parse_json', '[{},{}]'),
])
def test_row_limit(method, data):
    with pytest.raises(AuthLogRowLimitError):
        getattr(AuthLogParser(1), method)(data)
