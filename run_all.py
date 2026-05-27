"""
run_all.py
----------
Entry point that executes all alerters in sequence.
Can be run manually or scheduled via cron / Docker.

Usage:
    python run_all.py                  # run all alerters
    python run_all.py --only ad        # run only Active Directory alerters
    python run_all.py --only db        # run only database alerters
"""

import sys
import logging
import datetime

logger = logging.getLogger(__name__)


def run_all(filter_tag: str = None) -> None:
    alerters = [
        # (tag, module_path, description)
        ("ad", "alerters.ad_user_created",      "AD — User account created (4720)"),
        ("db", "alerters.oracle_system_grant",   "Oracle — SYSTEM GRANT"),
        ("db", "alerters.postgres_user_changes", "PostgreSQL — User & permission changes"),
    ]

    print(f"\n{'='*55}")
    print(f"  SIEM Alerting Framework — {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*55}\n")

    for tag, module_path, description in alerters:
        if filter_tag and tag != filter_tag:
            continue

        print(f"[→] Running: {description}")
        try:
            module = __import__(module_path, fromlist=["run"])
            module.run()
            print(f"[✔] Done: {description}\n")
        except Exception as e:
            logger.error(f"[✖] Failed: {description} — {e}\n")

    print("All alerters completed.")


if __name__ == "__main__":
    tag = None
    if "--only" in sys.argv:
        idx = sys.argv.index("--only")
        if idx + 1 < len(sys.argv):
            tag = sys.argv[idx + 1]

    run_all(filter_tag=tag)
