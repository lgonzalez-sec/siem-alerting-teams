"""
alerters/oracle_system_grant.py
--------------------------------
Detects SYSTEM GRANT privilege assignments in Oracle DB via Wazuh audit logs.
Sends a structured Teams alert with user, host, privilege, and timestamp.

Typical schedule: every hour or on-demand.
"""

import datetime
import logging
from core import get_aggregations, send_teams

logger = logging.getLogger(__name__)

LOOKBACK    = "now-20d"
RULE_GROUP  = "Oracle_AuditDB"
ALERT_TITLE = "Oracle DB — System Privilege Granted (SYSTEM GRANT)"


def fetch_events() -> list:
    """Query Wazuh for successful Oracle SYSTEM GRANT events."""
    logger.info("Querying Oracle SYSTEM GRANT events...")

    query = {
        "size": 0,
        "query": {
            "bool": {
                "filter": [
                    {"match_phrase": {"rule.groups": RULE_GROUP}},
                    {"match_phrase": {"rule.description": "Evento: Asignacion de privilegio del sistema (SYSTEM GRANT) - DB"}},
                    {"match_phrase": {"data.code.return": '"0"'}},
                    {"range": {"timestamp": {"from": LOOKBACK, "to": "now"}}},
                ]
            }
        },
        "aggregations": {
            "db_users": {
                "terms": {"field": "data.rol.user", "size": 5000},
                "aggs": {
                    "hosts": {
                        "terms": {"field": "data.user.host", "size": 999},
                        "aggs": {
                            "privileges": {
                                "terms": {"field": "data.code.privilegio", "size": 5000},
                                "aggs": {
                                    "os_users": {
                                        "terms": {"field": "data.user.action", "size": 999},
                                        "aggs": {
                                            "dates": {
                                                "terms": {
                                                    "field": "@timestamp",
                                                    "size": 1,
                                                    "order": {"_key": "desc"},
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

    return get_aggregations(query).get("db_users", {}).get("buckets", [])


def build_message(buckets: list) -> str:
    """Build a Markdown Teams message from aggregation buckets."""
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = [f"**Report generated:** {now}", ""]

    for db_user in buckets:
        for host in db_user["hosts"]["buckets"]:
            for priv in host["privileges"]["buckets"]:
                for os_user in priv["os_users"]["buckets"]:
                    for date in os_user["dates"]["buckets"]:
                        lines += [
                            "---",
                            f"- **DB user:** `{db_user['key']}`",
                            f"- **Source host:** `{host['key']}`",
                            f"- **Privilege granted:** `{priv['key']}`",
                            f"- **OS user:** `{os_user['key']}`",
                            f"- **Timestamp:** {date.get('key_as_string', 'N/A')}",
                            "",
                        ]

    return "\n".join(lines)


def run() -> None:
    buckets = fetch_events()

    if not buckets:
        logger.info("No Oracle SYSTEM GRANT events found.")
        return

    message = build_message(buckets)
    send_teams(
        title=ALERT_TITLE,
        message=message,
        summary="Oracle SYSTEM GRANT privilege assignment detected",
    )


if __name__ == "__main__":
    run()
