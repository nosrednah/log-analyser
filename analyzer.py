"""SSH auth log analyzer — single-pass threat stats and brute-force alerts."""
from collections import Counter
from datetime import datetime
from typing import Any

from parser import parse_ssh_log

# An IP exceeding this many failed authentications is flagged as brute-force.
# 10 mirrors fail2ban's default maxretry threshold. Tune for your environment.
BRUTE_FORCE_THRESHOLD = 10


def analyze(filepath: str) -> dict[str, Any]:
    total = accepted = failed = invalid = 0
    failed_by_ip: Counter[str] = Counter()
    failed_by_user: Counter[str] = Counter()
    hourly: Counter[int] = Counter()

    # Single streaming pass — parser yields one entry at a time, so memory
    # is O(unique IPs + unique users), not O(log size).
    for entry in parse_ssh_log(filepath):
        total += 1
        status = entry['status']
        if status == 'Accepted':
            accepted += 1
            continue
        if status == 'Failed':
            failed += 1
        else:
            invalid += 1
        failed_by_ip[entry['ip']] += 1
        failed_by_user[entry['user']] += 1
        try:
            # Syslog timestamps omit the year. We prepend a sentinel year so
            # strptime is unambiguous (Python 3.15 will require this). Only
            # the hour is used downstream, so the year choice doesn't matter;
            # cross-year analysis would need the year inferred from file mtime.
            hourly[datetime.strptime('1900 ' + entry['timestamp'], "%Y %b %d %H:%M:%S").hour] += 1
        except ValueError:
            pass

    brute_force = {ip: c for ip, c in failed_by_ip.items() if c > BRUTE_FORCE_THRESHOLD}
    top_user = failed_by_user.most_common(1)[0][0] if failed_by_user else None
    peak_hour = max(hourly, key=hourly.get) if hourly else None

    return {
        'total': total,
        'total_failed': failed + invalid,
        'total_invalid_user': invalid,
        'total_accepted': accepted,
        'unique_attacker_ips': len(failed_by_ip),
        'top_targeted_user': top_user,
        'peak_attack_hour': peak_hour,
        'failed_by_ip': dict(failed_by_ip),
        'brute_force_ips': brute_force,
        'failed_by_user': dict(failed_by_user),
        'attacks_by_hour': {str(h): hourly.get(h, 0) for h in range(24)},
    }


if __name__ == '__main__':
    r = analyze('logs/auth.log')
    print(f"Total entries:          {r['total']}")
    print(f"Failed (incl. Invalid): {r['total_failed']}")
    print(f"  of which Invalid user:{r['total_invalid_user']}")
    print(f"Accepted:               {r['total_accepted']}")
    print(f"Unique attacker IPs:    {r['unique_attacker_ips']}")
    print(f"Top targeted user:      {r['top_targeted_user']}")
    print(f"Peak attack hour:       {r['peak_attack_hour']}")
    print(f"\nBrute-force IPs (>{BRUTE_FORCE_THRESHOLD} failures): {r['brute_force_ips']}")
