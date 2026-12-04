"""Operator CLI for live Tier 3 safe-state approvals (mTLS + X-Operator-Key).

    docker compose exec receiver python scripts/operator_cli.py list
    docker compose exec receiver python scripts/operator_cli.py approve 1 --operator aykhan
    docker compose exec receiver python scripts/operator_cli.py deny 1 --operator aykhan --reason "false alarm"
    docker compose exec receiver python scripts/operator_cli.py watch
"""
import argparse
import os
import pathlib
import sys
import time

import httpx

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine.tls import tls_context


def _base_url():
    in_docker = pathlib.Path("/certs/ca.crt").exists()
    url = os.environ.get("RECEIVER_URL")
    if not url:
        url = "https://127.0.0.1:8000" if in_docker else "http://127.0.0.1:8000"
    return url.rstrip("/")


def _client():
    in_docker = pathlib.Path("/certs/ca.crt").exists()
    default_cert = "/certs/operator.crt" if pathlib.Path("/certs/operator.crt").exists() else "/certs/detector.crt"
    default_key = "/certs/operator.key" if pathlib.Path("/certs/operator.key").exists() else "/certs/detector.key"
    ca = os.environ.get("TLS_CA_CERT", "/certs/ca.crt" if in_docker else None)
    cert = os.environ.get("TLS_CLIENT_CERT", default_cert if in_docker else None)
    ckey = os.environ.get("TLS_CLIENT_KEY", default_key if in_docker else None)
    ctx = tls_context(ca, cert, ckey)
    return httpx.Client(verify=ctx) if ctx is not None else httpx.Client()


def _headers():
    key = os.environ.get("OPERATOR_KEY")
    return {"X-Operator-Key": key} if key else {}


def _fmt_row(r):
    rem = max(0.0, r["expires_at"] - time.time()) if r["status"] == "pending" else 0.0
    extra = f"expires in {rem:4.1f}s" if r["status"] == "pending" else f"by={r.get('decided_by') or '-'} reason={r.get('reason') or '-'}"
    return (f"  inc #{r['incident_id']:<3} [{r['status'].upper():<8}] {r.get('technique') or '-':<8} "
            f"{r.get('incident_class') or '-':<20} {r.get('subsystem') or '-':<10} ({extra})")


def cmd_list(client, base):
    r = client.get(f"{base}/approvals", headers=_headers(), timeout=5)
    r.raise_for_status()
    rows = r.json()
    if not rows:
        print("No Tier 3 approval requests.")
        return
    print("Tier 3 Operator Approvals:")
    for row in rows:
        print(_fmt_row(row))


def cmd_decide(client, base, incident_id, decision, operator, reason):
    r = client.post(
        f"{base}/approvals/{incident_id}",
        json={"decision": decision, "operator": operator, "reason": reason},
        headers=_headers(),
        timeout=5,
    )
    if r.status_code != 200:
        print(f"ERROR HTTP {r.status_code}: {r.text}", file=sys.stderr)
        sys.exit(1)
    row = r.json()
    print(f"OK: incident #{row['incident_id']} -> {row['status'].upper()} (operator={row['decided_by']})")


def cmd_watch(client, base, operator):
    print(f"Watching {base}/approvals as operator '{operator}' (Ctrl+C to exit)...")
    seen_pending = set()
    try:
        while True:
            r = client.get(f"{base}/approvals", headers=_headers(), timeout=5)
            r.raise_for_status()
            pending = [row for row in r.json() if row["status"] == "pending"]
            for row in pending:
                iid = row["incident_id"]
                key = (iid, row.get("created_at"))
                if key not in seen_pending:
                    seen_pending.add(key)
                    print("\nTIER 3 APPROVAL REQUIRED:")
                    print(_fmt_row(row))
                    ans = input(f"Approve Tier 3 safe-state stop for incident #{iid}? [a=approve / d=deny / s=skip]: ").strip().lower()
                    if ans in ("a", "approve", "y", "yes"):
                        cmd_decide(client, base, iid, "approve", operator, "confirmed via operator CLI")
                    elif ans in ("d", "deny", "n", "no"):
                        cmd_decide(client, base, iid, "deny", operator, "denied via operator CLI")
                    else:
                        print(f"Skipped incident #{iid} (still pending until expiry).")
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nStopped watching.")


def main():
    p = argparse.ArgumentParser(description="Live Tier 3 operator approval CLI")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="List pending and recent Tier 3 approvals")
    for action in ("approve", "deny"):
        sp = sub.add_parser(action, help=f"{action.title()} a pending Tier 3 incident")
        sp.add_argument("incident_id", type=int)
        sp.add_argument("--operator", default="operator")
        sp.add_argument("--reason", default="")
    wp = sub.add_parser("watch", help="Poll for pending Tier 3 requests and prompt interactively")
    wp.add_argument("--operator", default="operator")
    args = p.parse_args()

    base = _base_url()
    with _client() as client:
        if args.cmd == "list":
            cmd_list(client, base)
        elif args.cmd in ("approve", "deny"):
            cmd_decide(client, base, args.incident_id, args.cmd, args.operator, args.reason)
        elif args.cmd == "watch":
            cmd_watch(client, base, args.operator)


if __name__ == "__main__":
    main()
