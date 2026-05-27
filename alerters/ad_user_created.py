"""
alerters/ad_user_created.py
---------------------------
Detects Windows Security Event 4720 (user account created) via Wazuh.
Sends a structured Teams alert grouped by domain controller.

Typical schedule: every 30 minutes or on-demand.
"""

import datetime
import logging
from core import get_hits, send_teams

logger = logging.getLogger(__name__)

LOOKBACK     = "now-30d"   # adjust to your polling interval
EVENT_ID     = "4720"
ALERT_TITLE  = "Active Directory — New User Account Created"


def fetch_events() -> list:
    """Query Wazuh for Windows event 4720 (user account created)."""
    logger.info(f"Querying event {EVENT_ID} (user account created)...")

    query = {
        "size": 10000,
        "query": {
            "bool": {
                "filter": [
                    {"match_phrase": {"data.win.system.eventID": EVENT_ID}},
                    {"exists":       {"field": "data.win.eventdata.userPrincipalName"}},
                    {"range":        {"timestamp": {"gte": LOOKBACK}}},
                ]
            }
        },
        "sort": [{"timestamp": {"order": "desc"}}],
        "_source": [
            "timestamp",
            "data.win.eventdata.samAccountName",
            "data.win.eventdata.userPrincipalName",
            "data.win.eventdata.subjectUserName",
            "data.win.system.computer",
            "agent.name",
            "agent.ip",
        ],
    }

    return get_hits(query)


def build_message(events: list) -> str:
    """Build a Markdown Teams message grouped by domain controller."""
    now = datetime.datetime.now().strftime("%d/%m/%Y %H:%M:%S")

    lines = [
        f"**Report generated:** {now}",
        f"**Total events:** {len(events)}",
        "",
    ]

    # Group by domain controller
    by_dc: dict[str, list] = {}
    for hit in events:
        src  = hit.get("_source", {})
        win  = src.get("data", {}).get("win", {})
        dc   = win.get("system", {}).get("computer", "Unknown")
        by_dc.setdefault(dc, []).append({
            "account":    win.get("eventdata", {}).get("samAccountName", "N/A"),
            "principal":  win.get("eventdata", {}).get("userPrincipalName", "N/A"),
            "created_by": win.get("eventdata", {}).get("subjectUserName", "N/A"),
            "timestamp":  src.get("timestamp", "N/A")[:19].replace("T", " "),
            "agent":      src.get("agent", {}).get("name", "N/A"),
        })

    for dc, dc_events in by_dc.items():
        lines.append(f"### Domain Controller: {dc}")
        for e in dc_events:
            lines += [
                f"- **Account created:** `{e['account']}`",
                f"  - **UPN:** {e['principal']}",
                f"  - **Created by:** {e['created_by']}",
                f"  - **Timestamp:** {e['timestamp']}",
                f"  - **Agent:** {e['agent']}",
                "",
            ]

    return "\n".join(lines)


def run() -> None:
    events = fetch_events()

    if not events:
        logger.info("No user creation events found in the lookback window.")
        return

    message = build_message(events)
    send_teams(
        title=ALERT_TITLE,
        message=message,
        summary=f"{len(events)} new AD account(s) detected",
    )


if __name__ == "__main__":
    run()
