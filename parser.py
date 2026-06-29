"""SSH auth log parser.

Streams entries as a generator so multi-GB logs parse in constant memory.
Each yielded dict has: timestamp, status ('Failed' | 'Accepted' | 'Invalid'),
user, ip.
"""
import re
from typing import Iterator

# 'Failed/Accepted password for [invalid user] <user> from <ip>'.
# The optional 'invalid user ' segment catches lines like
# 'Failed password for invalid user fakeuser from 1.2.3.4 port 22'.
_AUTH_PATTERN = re.compile(
    r'(\w+\s+\d+\s+\d+:\d+:\d+).*?'
    r'(Failed|Accepted)\s+password\s+for\s+(?:invalid user )?(\S+)\s+from\s+(\d+\.\d+\.\d+\.\d+)'
)

# 'Invalid user <user> from <ip>' — username probe emitted before any password
# attempt. This is the single strongest signal of a brute-force username spray.
_INVALID_USER_PATTERN = re.compile(
    r'(\w+\s+\d+\s+\d+:\d+:\d+).*?Invalid user\s+(\S+)\s+from\s+(\d+\.\d+\.\d+\.\d+)'
)


def parse_ssh_log(filepath: str) -> Iterator[dict]:
    with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            m = _AUTH_PATTERN.search(line)
            if m:
                yield {
                    'timestamp': m.group(1),
                    'status': m.group(2),
                    'user': m.group(3),
                    'ip': m.group(4),
                }
                continue
            m = _INVALID_USER_PATTERN.search(line)
            if m:
                yield {
                    'timestamp': m.group(1),
                    'status': 'Invalid',
                    'user': m.group(2),
                    'ip': m.group(3),
                }
