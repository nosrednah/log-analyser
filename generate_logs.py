"""Generate a realistic-looking SSH auth.log for the dashboard demo.

Mixes three line types so the analyzer exercises every code path:
  - Failed password for <user> from <ip>           (~70%)
  - Accepted password for <user> from <ip>         (~15%)
  - Invalid user <name> from <ip>                  (~15%)
"""
import random
from datetime import datetime, timedelta

IPS = ['192.168.1.100', '10.0.0.45', '172.16.0.23', '45.33.32.156', '8.8.8.8']
REAL_USERS = ['root', 'admin', 'anderson', 'user1', 'ubuntu']
BOGUS_USERS = ['test', 'oracle', 'postgres', 'guest', 'pi', 'support']

START = datetime(2026, 5, 1, 0, 0, 0)
N = 200

lines = []
for _ in range(N):
    t = START + timedelta(seconds=random.randint(0, 86400))
    kind = random.choices(['failed', 'accepted', 'invalid'], weights=[70, 15, 15])[0]
    ip = random.choice(IPS)
    ts = t.strftime('%b %d %H:%M:%S')

    if kind == 'failed':
        user = random.choice(REAL_USERS)
        lines.append(f'{ts} server sshd[1234]: Failed password for {user} from {ip} port 22')
    elif kind == 'accepted':
        user = random.choice(REAL_USERS)
        lines.append(f'{ts} server sshd[1234]: Accepted password for {user} from {ip} port 22')
    else:
        user = random.choice(BOGUS_USERS)
        lines.append(f'{ts} server sshd[1234]: Invalid user {user} from {ip} port 22')

lines.sort()
with open('logs/auth.log', 'w', encoding='utf-8') as f:
    f.write('\n'.join(lines))
print(f'Done — {N} log entries generated')
