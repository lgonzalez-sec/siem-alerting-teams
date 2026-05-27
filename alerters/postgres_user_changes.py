"""
alerters/postgres_user_changes.py
----------------------------------
Detects structural user and permission changes in PostgreSQL via Wazuh audit logs.
Monitored operations: CREATE ROLE, DROP ROLE, CREATE USER, ALTER ROLE, ALTER USER.

Typical schedule: every hour.
"""

import datetime
import logging
from core import get_aggregations, send_teams

logger = logging.getLogger(__name__)

LOOKBACK   = "now-1h"
RULE_GROUP = "postgresql"
ALERT_TITLE = "PostgreSQL — User & Permission Changes Detected"

MONITORED_OPERATIONS = [
    "CREATE ROLE",
    "DROP ROLE",
    "CREATE USER",
    "ALTER ROLE",
    "ALTER USER",
]


def fetch_events() -> dict:
    """Query Wazuh for PostgreSQL user/permission change events."""
    logger.info("Querying PostgreSQL user and permission change events...")

    query = {
        "size": 0,
        "query": {
            "bool": {
                "filter": [
                    {"match_phrase": {"rule.groups": RULE_GROUP}},
                    {"terms": {"data.operation": MONITORED_OPERATIONS}},
                    {
                        "range": {
                            "timestamp": {
                                "from": LOOKBACK,
                                "to": "now",
                                "format": "strict_date_optional_time",
                            }
                        }
                    },
                ]
            }
        },
        "aggs": {
            "db_users": {
                "terms": {"field": "data.dstuser", "size": 999},
                "aggs": {
                    "clients": {
                        "terms": {"field": "data.client", "size": 999},
                        "aggs": {
                            "databases": {
                                "terms": {"field": "data.db", "size": 999},
                                "aggs": {
                                    "apps": {
                                        "terms": {"field": "data.app", "size": 999},
                                        "aggs": {
                                            "servers": {
                                                "terms": {"field": "agent.name", "size": 999},
                                                "aggs": {
                                                    "server_ips": {
                                                        "terms": {"field": "agent.ip", "size": 999},
                                                        "aggs": {
                                                            "operations": {
                                                                "terms": {"field": "data.operation", "size": 50},
                                                                "aggs": {
                                                                    "dates": {
                                                                        "date_histogram": {
                                                                            "field": "timestamp",
                                                                            "calendar_interval": "minute",
                                                                            "format": "yyyy-MM-dd HH:mm:ss",
                                                                        }
                                                                    }
                                                                },
                                                            }
                                                        },
                                                    }
                                                },
                                            }
                                        },
                                    }
                                },
                            }
                        },
                    }
                },
            }
        },
    }

    return get_aggregations(query)


def build_message(aggregations: dict) -> str | None:
    """Build a Markdown Teams message from aggregation buckets."""
    if "db_users" not in aggregations:
        return None

    now = datetime.datetime.now().strftime("%d/%m/%Y %H:%M:%S")
    lines = [f"**Report generated:** {now}", ""]
    found = False

    for user in aggregations["db_users"]["buckets"]:
        for client in user["clients"]["buckets"]:
            for db in client["databases"]["buckets"]:
                for app in db["apps"]["buckets"]:
                    for server in app["servers"]["buckets"]:
                        for ip in server["server_ips"]["buckets"]:
                            for op in ip["operations"]["buckets"]:
                                for date in op["dates"]["buckets"]:
                                    found = True
                                    lines += [
                                        "---",
                                        f"- **Operation:** `{op['key']}`",
                                        f"  - **DB user:** `{user['key']}`",
                                        f"  - **Source host:** `{client['key']}`",
                                        f"  - **Database:** `{db['key']}`",
                                        f"  - **Application:** `{app['key']}`",
                                        f"  - **Server:** `{server['key']}` ({ip['key']})",
                                        f"  - **Timestamp:** {date['key_as_string']}",
                                        "",
                                    ]

    return "\n".join(lines) if found else None


def run() -> None:
    aggregations = fetch_events()
    message = build_message(aggregations)

    if not message:
        logger.info("No PostgreSQL user/permission change events in lookback window.")
        return

    send_teams(
        title=ALERT_TITLE,
        message=message,
        summary="PostgreSQL user or permission change detected",
    )


if __name__ == "__main__":
    run()
