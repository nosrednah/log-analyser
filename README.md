# SSH Log Analyser

A dark-themed web dashboard that parses SSH `auth.log` files and surfaces brute-force threats, attack patterns, and login timelines.

Built as a portfolio project demonstrating log parsing, threat detection, and data visualisation.

---

## Features

- **Threat detection** — flags IPs that exceed a configurable failed-login threshold (`BRUTE_FORCE_THRESHOLD`, default 10, mirroring fail2ban's `maxretry`).
- **Invalid-user probe detection** — catches `Invalid user <name> from <ip>` lines, the strongest signal of a username spray.
- **Streaming parser** — the parser is a generator, so multi-GB logs are processed in constant memory.
- **Single-pass analyzer** — one streaming pass over the file computes every KPI; memory stays O(unique IPs + unique users).
- **Top-line KPIs** — total entries, failed/accepted/invalid counts, unique attacker IPs, top targeted user, peak attack hour.
- **Charts** — failed attempts per IP, targeted users, 24-hour attack timeline (Chart.js).
- **File upload** — analyse any `auth.log` directly from the browser. Uploads are capped at 10 MB and rejected with a 413.
- **Dark UI** — slate-blue theme built with plain CSS.

---

## Tech Stack

| Layer      | Technology                  |
|------------|-----------------------------|
| Backend    | Python 3.10+, Flask         |
| Parsing    | Regex-based, generator      |
| Frontend   | HTML/CSS, Chart.js          |
| Tests      | pytest                      |
| Deployment | Render (gunicorn)           |

---

## Local Setup

```bash
git clone https://github.com/your-username/log-analyser.git
cd log-analyser
pip install -r requirements.txt
python app.py
```

Open [http://localhost:5000](http://localhost:5000).

The dashboard loads the bundled sample log by default. Use the **Upload Log File** panel to analyse your own file.

### Running tests

```bash
pip install -r requirements-dev.txt
pytest
```

### Regenerating the sample log

```bash
python generate_logs.py
```

---

## Project Structure

```
log-analyser/
├── app.py              # Flask routes, upload handling, 10 MB cap
├── parser.py           # Streaming regex parser (generator)
├── analyzer.py         # Single-pass threat-stats engine
├── generate_logs.py    # Synthetic sample-log generator
├── requirements.txt    # Runtime dependencies
├── requirements-dev.txt# Dev dependencies (pytest)
├── pytest.ini
├── render.yaml         # Render deployment blueprint
├── logs/
│   └── auth.log        # Bundled sample SSH auth log
├── templates/
│   └── index.html      # Dashboard UI
└── tests/
    ├── test_parser.py
    └── test_analyzer.py
```

---

## API

| Endpoint      | Method | Returns                              |
|---------------|--------|--------------------------------------|
| `/`           | GET    | Dashboard HTML                       |
| `/api/stats`  | GET    | JSON stats for the bundled sample log|
| `/upload`     | POST   | JSON stats for an uploaded log file  |

The JSON response shape:

```json
{
  "total": 200,
  "total_failed": 168,
  "total_invalid_user": 30,
  "total_accepted": 32,
  "unique_attacker_ips": 5,
  "top_targeted_user": "anderson",
  "peak_attack_hour": 14,
  "failed_by_ip": { "192.168.1.100": 41, ... },
  "brute_force_ips": { "192.168.1.100": 41, ... },
  "failed_by_user": { "root": 60, ... },
  "attacks_by_hour": { "0": 4, "1": 6, ... "23": 8 }
}
```

---

## Deployment on Render

The project ships with a `render.yaml` blueprint:

1. Push the repo to GitHub.
2. Go to [render.com](https://render.com) → **New Web Service** → connect your repo.
3. Render detects `render.yaml` and configures everything automatically.

Manual setup:

| Setting       | Value                            |
|---------------|----------------------------------|
| Build command | `pip install -r requirements.txt`|
| Start command | `gunicorn app:app`               |
| Environment   | Python 3                         |

---

## Log Format

The parser handles standard Linux `auth.log` lines:

```
May 10 14:21:03 hostname sshd[2134]: Failed password for root from 203.0.113.5 port 22 ssh2
May 10 14:22:11 hostname sshd[2135]: Accepted password for deploy from 10.0.0.1 port 22 ssh2
May 10 14:23:02 hostname sshd[2136]: Invalid user oracle from 203.0.113.5 port 22
May 10 14:23:03 hostname sshd[2136]: Failed password for invalid user oracle from 203.0.113.5 port 22 ssh2
```

> **Note:** syslog timestamps omit the year, so `datetime.strptime` defaults to 1900. Hour-of-day stats are unaffected; cross-year analysis would need the year inferred from file mtime.

---

## License

MIT
