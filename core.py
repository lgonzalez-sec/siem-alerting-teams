"""
core.py
-------
Shared configuration loader, Wazuh client, and Teams notifier.
All alerters import from here — credentials never hardcoded.
"""

import os
import logging
import requests
import urllib3
from requests.auth import HTTPBasicAuth

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)


# ── Configuration ─────────────────────────────────────────────────────────────
WAZUH_BASE_URL = os.getenv("WAZUH_BASE_URL", "https://wazuh.lab.local:9200")
WAZUH_USER     = os.getenv("WAZUH_USER", "admin")
WAZUH_PASS     = os.getenv("WAZUH_PASS", "changeme")
WAZUH_INDEX    = os.getenv("WAZUH_INDEX", "wazuh-alerts-*")

TEAMS_WEBHOOK_URL = os.getenv("TEAMS_WEBHOOK_URL", "")


# ── Wazuh / OpenSearch client ─────────────────────────────────────────────────
def wazuh_search(query: dict) -> dict:
    """
    Execute an OpenSearch query against the Wazuh index.
    Returns the full response dict, or an empty dict on error.
    """
    url  = f"{WAZUH_BASE_URL}/{WAZUH_INDEX}/_search"
    auth = HTTPBasicAuth(WAZUH_USER, WAZUH_PASS)

    try:
        response = requests.post(
            url,
            json=query,
            headers={"Content-Type": "application/json"},
            auth=auth,
            verify=False,
            timeout=30,
        )
        response.raise_for_status()
        return response.json()
    except requests.RequestException as e:
        logger.error(f"Wazuh query failed: {e}")
        return {}


def get_hits(query: dict) -> list:
    """Return the hits list from a Wazuh search query."""
    return wazuh_search(query).get("hits", {}).get("hits", [])


def get_aggregations(query: dict) -> dict:
    """Return the aggregations dict from a Wazuh search query."""
    return wazuh_search(query).get("aggregations", {})


# ── Teams notifier ────────────────────────────────────────────────────────────
def send_teams(title: str, message: str, summary: str = "") -> bool:
    """
    Send a message to a Microsoft Teams channel via incoming webhook.

    Args:
        title:   Card title shown in the Teams notification.
        message: Markdown body of the message.
        summary: Short summary for the notification toast.

    Returns:
        True if the message was delivered successfully, False otherwise.
    """
    if not TEAMS_WEBHOOK_URL:
        logger.error("TEAMS_WEBHOOK_URL is not set. Check your .env file.")
        return False

    payload = {
        "title":   title,
        "text":    message,
        "summary": summary or title,
    }

    try:
        response = requests.post(
            TEAMS_WEBHOOK_URL,
            json=payload,
            headers={"Content-Type": "application/json"},
            timeout=30,
        )
        response.raise_for_status()
        logger.info(f"Teams notification sent: {title}")
        return True
    except requests.RequestException as e:
        logger.error(f"Failed to send Teams notification: {e}")
        return False
