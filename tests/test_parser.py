import os
import tempfile
import types

import pytest

from parser import parse_ssh_log


def write_log(content: str) -> str:
    fd, path = tempfile.mkstemp(suffix='.log')
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(content)
    return path


@pytest.fixture
def log_file():
    paths = []
    def _make(content: str) -> str:
        p = write_log(content)
        paths.append(p)
        return p
    yield _make
    for p in paths:
        os.unlink(p)


def test_returns_a_generator(log_file):
    assert isinstance(parse_ssh_log(log_file('')), types.GeneratorType)


def test_parses_failed_password(log_file):
    path = log_file(
        "May 01 00:04:12 server sshd[1234]: Failed password for root from 192.168.1.100 port 22\n"
    )
    entries = list(parse_ssh_log(path))
    assert entries == [{
        'timestamp': 'May 01 00:04:12',
        'status': 'Failed',
        'user': 'root',
        'ip': '192.168.1.100',
    }]


def test_parses_accepted_password(log_file):
    path = log_file(
        "May 01 00:01:23 server sshd[1234]: Accepted password for anderson from 10.0.0.45 port 22\n"
    )
    entries = list(parse_ssh_log(path))
    assert len(entries) == 1
    assert entries[0]['status'] == 'Accepted'
    assert entries[0]['user'] == 'anderson'


def test_parses_invalid_user(log_file):
    path = log_file(
        "May 02 03:45:01 server sshd[1234]: Invalid user fakeuser from 45.33.32.156 port 22\n"
    )
    entries = list(parse_ssh_log(path))
    assert entries == [{
        'timestamp': 'May 02 03:45:01',
        'status': 'Invalid',
        'user': 'fakeuser',
        'ip': '45.33.32.156',
    }]


def test_parses_failed_password_for_invalid_user(log_file):
    # When sshd has both 'Invalid user X' and 'Failed password for invalid user X',
    # the second variant should still be classified as a Failed password attempt.
    path = log_file(
        "May 02 03:45:02 server sshd[1234]: Failed password for invalid user fakeuser from 45.33.32.156 port 22\n"
    )
    entries = list(parse_ssh_log(path))
    assert entries[0]['status'] == 'Failed'
    assert entries[0]['user'] == 'fakeuser'


def test_skips_unrelated_lines(log_file):
    path = log_file(
        "May 01 00:00:00 server cron[999]: (root) CMD (run-parts /etc/cron.hourly)\n"
        "May 01 00:00:00 server systemd[1]: Started Daily Cleanup.\n"
    )
    assert list(parse_ssh_log(path)) == []


def test_handles_empty_file(log_file):
    assert list(parse_ssh_log(log_file(''))) == []


def test_mixed_entries_preserve_order(log_file):
    path = log_file(
        "May 01 00:00:01 server sshd[1]: Failed password for root from 1.1.1.1 port 22\n"
        "May 01 00:00:02 server sshd[1]: Accepted password for me from 2.2.2.2 port 22\n"
        "May 01 00:00:03 server sshd[1]: Invalid user x from 3.3.3.3 port 22\n"
    )
    statuses = [e['status'] for e in parse_ssh_log(path)]
    assert statuses == ['Failed', 'Accepted', 'Invalid']
