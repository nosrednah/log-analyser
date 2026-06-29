import os
import tempfile

import pytest

from analyzer import analyze, BRUTE_FORCE_THRESHOLD


def write_lines(lines: list[str]) -> str:
    fd, path = tempfile.mkstemp(suffix='.log')
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))
        if lines:
            f.write('\n')
    return path


@pytest.fixture
def log_file():
    paths = []
    def _make(lines: list[str]) -> str:
        p = write_lines(lines)
        paths.append(p)
        return p
    yield _make
    for p in paths:
        os.unlink(p)


def test_counts_failed_and_accepted(log_file):
    path = log_file([
        "May 01 00:00:01 server sshd[1]: Failed password for root from 1.1.1.1 port 22",
        "May 01 00:00:02 server sshd[1]: Accepted password for me from 2.2.2.2 port 22",
        "May 01 00:00:03 server sshd[1]: Failed password for root from 1.1.1.1 port 22",
    ])
    r = analyze(path)
    assert r['total'] == 3
    assert r['total_failed'] == 2
    assert r['total_accepted'] == 1
    assert r['total_invalid_user'] == 0


def test_invalid_user_rolls_into_total_failed(log_file):
    path = log_file([
        "May 01 00:00:01 server sshd[1]: Invalid user fake from 9.9.9.9 port 22",
        "May 01 00:00:02 server sshd[1]: Failed password for root from 9.9.9.9 port 22",
    ])
    r = analyze(path)
    assert r['total_invalid_user'] == 1
    assert r['total_failed'] == 2  # 1 Failed + 1 Invalid
    assert r['failed_by_ip']['9.9.9.9'] == 2


def test_brute_force_flags_ips_above_threshold(log_file):
    high = [
        f"May 01 00:00:{i:02d} server sshd[1]: Failed password for root from 1.1.1.1 port 22"
        for i in range(BRUTE_FORCE_THRESHOLD + 2)
    ]
    low = [
        f"May 01 00:01:{i:02d} server sshd[1]: Failed password for root from 2.2.2.2 port 22"
        for i in range(5)
    ]
    r = analyze(log_file(high + low))
    assert '1.1.1.1' in r['brute_force_ips']
    assert r['brute_force_ips']['1.1.1.1'] == BRUTE_FORCE_THRESHOLD + 2
    assert '2.2.2.2' not in r['brute_force_ips']


def test_peak_attack_hour(log_file):
    lines = [
        f"May 01 03:00:{i:02d} server sshd[1]: Failed password for root from 1.1.1.1 port 22"
        for i in range(5)
    ] + [
        f"May 01 14:00:{i:02d} server sshd[1]: Failed password for root from 2.2.2.2 port 22"
        for i in range(2)
    ]
    r = analyze(log_file(lines))
    assert r['peak_attack_hour'] == 3


def test_top_targeted_user(log_file):
    lines = (
        ["May 01 00:00:00 server sshd[1]: Failed password for root from 1.1.1.1 port 22"] * 4
        + ["May 01 00:00:00 server sshd[1]: Failed password for admin from 1.1.1.1 port 22"] * 1
    )
    r = analyze(log_file(lines))
    assert r['top_targeted_user'] == 'root'


def test_unique_attacker_ip_count(log_file):
    r = analyze(log_file([
        "May 01 00:00:01 server sshd[1]: Failed password for root from 1.1.1.1 port 22",
        "May 01 00:00:02 server sshd[1]: Failed password for root from 2.2.2.2 port 22",
        "May 01 00:00:03 server sshd[1]: Failed password for root from 1.1.1.1 port 22",
    ]))
    assert r['unique_attacker_ips'] == 2


def test_empty_log(log_file):
    r = analyze(log_file([]))
    assert r['total'] == 0
    assert r['total_failed'] == 0
    assert r['total_accepted'] == 0
    assert r['brute_force_ips'] == {}
    assert r['peak_attack_hour'] is None
    assert r['top_targeted_user'] is None
    assert r['unique_attacker_ips'] == 0


def test_hourly_buckets_cover_all_24_hours(log_file):
    r = analyze(log_file([
        "May 01 05:30:00 server sshd[1]: Failed password for root from 1.1.1.1 port 22",
    ]))
    assert set(r['attacks_by_hour'].keys()) == {str(h) for h in range(24)}
    assert r['attacks_by_hour']['5'] == 1
    assert r['attacks_by_hour']['0'] == 0
