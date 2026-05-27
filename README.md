# siem-alerting-teams

Lightweight **SOAR-style alerting framework** built on top of Wazuh.  
Queries the Wazuh OpenSearch API for specific security events and sends structured alerts to **Microsoft Teams** via webhook.

---

## What it monitors

| Category | Alerter | Events |
|---|---|---|
| Active Directory | `ad_user_created` | Windows Event 4720 — user account created |
| Oracle DB | `oracle_system_grant` | SYSTEM GRANT privilege assignments |
| PostgreSQL | `postgres_user_changes` | CREATE/DROP/ALTER ROLE, CREATE/ALTER USER |

> More alerters can be added by following the same pattern in `alerters/`.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    siem-alerting-teams                       │
│                                                             │
│   run_all.py                                                │
│       │                                                     │
│       ├── alerters/ad_user_created.py      ──┐              │
│       ├── alerters/oracle_system_grant.py  ──┤              │
│       └── alerters/postgres_user_changes.py ─┤              │
│                                              │              │
│                        core.py ◄─────────────┘              │
│                    (Wazuh client + Teams notifier)          │
│                           │                                 │
│              ┌────────────┴────────────┐                    │
│              ▼                         ▼                    │
│     Wazuh OpenSearch API      MS Teams Webhook              │
└─────────────────────────────────────────────────────────────┘
```

Each alerter follows the same pattern:
1. **Query** — OpenSearch DSL query against `wazuh-alerts-*`
2. **Parse** — extract and structure relevant fields from hits/aggregations
3. **Notify** — send formatted Markdown message to Teams via `core.send_teams()`

---

## Alert examples (Teams)

**Active Directory — User Created (Event 4720)**

![AD User Created](docs/screenshots/CreacionUsuario.png)

**PostgreSQL — User & Permission Changes**

![PostgreSQL Changes](docs/screenshots/EventosPostgresql.png)
---

## Setup

### 1. Clone the repository

```bash
git clone https://github.com/lgonzalez-sec/siem-alerting-teams.git
cd siem-alerting-teams
```

### 2. Configure environment

```bash
cp .env.example .env
# Edit .env with your Wazuh URL, credentials, and Teams webhook
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Run

```bash
# Run all alerters
python run_all.py

# Run only Active Directory alerters
python run_all.py --only ad

# Run only database alerters
python run_all.py --only db
```

### 5. Run with Docker

```bash
docker build -t siem-alerting-teams .
docker run --env-file .env siem-alerting-teams
```

---

## Adding a new alerter

1. Create `alerters/your_alerter.py`
2. Implement a `run()` function using `core.get_hits()` or `core.get_aggregations()`
3. Register it in `run_all.py`

```python
# alerters/your_alerter.py
from core import get_hits, send_teams

def run():
    events = get_hits({ ... })  # your OpenSearch query
    if events:
        send_teams(title="Your Alert", message=build_message(events))
```

---

## Project structure

```
siem-alerting-teams/
├── core.py                          # Wazuh client + Teams notifier
├── run_all.py                       # Entry point — runs all alerters
├── alerters/
│   ├── ad_user_created.py           # Windows Event 4720
│   ├── oracle_system_grant.py       # Oracle SYSTEM GRANT
│   └── postgres_user_changes.py     # PostgreSQL user/role changes
├── .env.example
├── requirements.txt
├── Dockerfile
└── .gitignore
```

---

## Requirements

- Python 3.10+
- Wazuh 4.x with OpenSearch API accessible
- Microsoft Teams incoming webhook

---

## Security notes

- All credentials loaded from environment variables — never hardcoded
- SSL verification warnings suppressed only for internal Wazuh connections (self-signed certs)
- `.env` is excluded from version control via `.gitignore`

---

## Author

**Lautaro Gonzalez** — Cybersecurity Analyst  
[linkedin.com/in/ltgonzalez](https://linkedin.com/in/ltgonzalez)
