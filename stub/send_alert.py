"""Fake alert sender. Stands in for Team B's detector so we are not blocked.

Supports optional mTLS via TLS_CA_CERT, TLS_CLIENT_CERT, TLS_CLIENT_KEY and ALERT_URL.
"""
import json
import os
import sys

import httpx

from engine.tls import tls_context

URL = os.environ.get("ALERT_URL", "http://localhost:8000/alert")


def main(path="schema/sample_alert.json"):
    with open(path) as f:
        alert = json.load(f)
    key = os.environ.get("ALERT_KEY")  # the same shared secret the receiver checks, when one is set
    url = os.environ.get("ALERT_URL", URL)
    ctx = tls_context()
    headers = {"X-Alert-Key": key} if key else None
    r = (httpx.post(url, json=alert, headers=headers, verify=ctx, timeout=5)
         if ctx is not None else httpx.post(url, json=alert, headers=headers, timeout=5))
    try:
        body = r.json()
    except ValueError:
        body = r.text
    print(r.status_code, body)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "schema/sample_alert.json")
