
"""
Parser module.

This module provides serveral functions for parsing inputs (stdin)
and outputs (stdout).

Nothing in this module affects the scanner's core functonality
"""

from urllib.parse import urlsplit
from pathlib import Path
import json


ALLOWED_SCHEMES = ("http://", "https://")

# Parse All dicts to print
def parse_dicts(dct: dict) -> dict:
    """
    This function is for decoration purposes
    """
    max_len = max((len(k) for k, v in dct.items()), default=0)
    return {f"{k:<{max_len}}": v for k, v in dct.items()}


def normalize_url(urls: list) -> dict: 
    """
    This function extracts the hostname/DNS and returns a dict with:
    original URL (from user input) as key
    Hostname/DNS as value
    """
    normalized = dict()
    for u in urls:
        u = u.strip()
        if not u:
            continue
        if not u.lower().startswith(ALLOWED_SCHEMES):
            u = "http://" + u.split("://", 1)[-1]
        normalized[u] = urlsplit(u).hostname
    return normalized


STATUS = {
    1: "Format Error",
    2: "Server Failure",
    3: "NXDOMAIN",
    5: "Query Refused"
}
def parse_dns_query(data: dict) -> list:
    records = list()

    for field, description in data.items():
        if field == "Status" and description == 3:
            records.append("NXDOMAIN")
            break
        if field == "Status" and description in STATUS.keys():
            records.append(STATUS[description])
            continue

        if field == "Authority":
            records.append("This domain does not have this record")
            continue
        if field == "Answer" and isinstance(description, list):
            for desc in description:
                records.append(desc['data'])

    return records


def read_data(value: str) -> bytes:
    """
    Accepts strings or files
    """
    if not value.startswith("@"):
        return value.encode()
    try:
        return Path(value[1:]).read_bytes()
    except OSError as e:
        raise ValueError(f"Invalid format: {value}")


def content_type(data: bytes) -> str:
    try:
        json.loads(data)
        return "application/json"
    except ValueError:
        return "application/x-www-form-urlencoded"




