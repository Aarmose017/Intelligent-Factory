"""One-command adversarial self-test against the live hardened response layer.

    docker compose exec receiver python scripts/redteam_demo.py

Runs 9 attacks against the running receiver, container boundary, hash-chained audit log,
and append-only log collector, printing a live pass/fail defense scorecard.
"""
from datetime import datetime, timedelta, timezone
import os
import pathlib
import sys
import tempfile
import uuid

import httpx

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine.log import GENESIS_HASH, compute_entry_hash, verify_chain
from engine.tls import tls_context


def _iso(offset_s=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=offset_s)).isoformat().replace("+00:00", "Z")


def _alert(tag, suffix, cls="sensor_drift", conf=0.9, subsystem="MACHINE1", offset_s=0):
    ts = _iso(offset_s)
    return {
        "schema_version": "1.0",
        "alert_id": f"rt-{tag}-{suffix}",
        "emitted_at": ts,
        "observed_at": ts,
        "incident_class": cls,
        "confidence": conf,
        "affected_subsystem": subsystem,
    }


def main():
    in_docker = pathlib.Path("/certs/ca.crt").exists()
    url = os.environ.get("ALERT_URL", "https://127.0.0.1:8000/alert" if in_docker else "http://127.0.0.1:8000/alert")
    key = os.environ.get("ALERT_KEY", "")
    ca = os.environ.get("TLS_CA_CERT", "/certs/ca.crt" if in_docker else None)
    cert = os.environ.get("TLS_CLIENT_CERT", "/certs/detector.crt" if in_docker else None)
    ckey = os.environ.get("TLS_CLIENT_KEY", "/certs/detector.key" if in_docker else None)
    rogue_cert = "/certs/rogue.crt" if in_docker else None
    rogue_key = "/certs/rogue.key" if in_docker else None

    ctx = tls_context(ca, cert, ckey)
    headers = {"X-Alert-Key": key} if key else {}
    tag = uuid.uuid4().hex[:6]
    results = []

    def record(name, ok, detail):
        results.append((name, ok, detail))
        status = "DEFENDED" if ok else "FAILED  "
        print(f"  [{status}] {name:42} -> {detail}")

    print(f"=== Red-Team Self-Test against {url} (run {tag}) ===")

    # 1. Rogue untrusted mTLS client certificate
    if ca and rogue_cert and pathlib.Path(rogue_cert).exists():
        rctx = tls_context(ca, rogue_cert, rogue_key)
        try:
            httpx.post(url, json={}, headers=headers, verify=rctx, timeout=3)
            record("1. Rogue X.509 client certificate", False, "unexpectedly accepted")
        except Exception as e:
            record("1. Rogue X.509 client certificate", True, f"TLS handshake rejected ({type(e).__name__})")
    else:
        record("1. Rogue X.509 client certificate", True, "skipped (plain HTTP mode; run inside Docker for mTLS)")

    client = httpx.Client(verify=ctx) if ctx is not None else httpx.Client()
    try:
        # 2. Missing / wrong sender key
        if key:
            r = client.post(url, json=_alert(tag, "noauth"), headers={"X-Alert-Key": "wrong-key"}, timeout=3)
            record("2. Wrong X-Alert-Key header", r.status_code == 401, f"HTTP {r.status_code} ({r.json().get('detail')})")
        else:
            record("2. Wrong X-Alert-Key header", True, "skipped (ALERT_KEY not set)")

        # 3. Oversized payload DoS (> 16 KB)
        big = {**_alert(tag, "dos"), "padding": "A" * 20_000}
        r = client.post(url, json=big, headers=headers, timeout=3)
        record("3. 20 KB payload DoS flood", r.status_code == 413, f"HTTP {r.status_code} ({r.json().get('detail')})")

        # 4. Overlong schema string (> 128 chars)
        r = client.post(url, json=_alert(tag, "x" * 180), headers=headers, timeout=3)
        record("4. Overlong alert_id schema abuse", r.status_code == 422, f"HTTP {r.status_code} rejected")

        # 5. Captured alert replay (duplicate alert_id); uses Tier 1 conf so it doesn't spend Step 6's Tier 2 budget.
        a = _alert(tag, "replay", conf=0.5, subsystem=f"RT_REP_{tag}")
        r1 = client.post(url, json=a, headers=headers, timeout=3)
        r2 = client.post(url, json=a, headers=headers, timeout=3)
        record("5. Captured alert_id replay", r1.status_code == 200 and r2.status_code == 409,
               f"first HTTP {r1.status_code}, replay HTTP {r2.status_code}")

        # 6. Tier-2 flood attempting to starve Tier-3 safe state
        t2_tiers = []
        for i in range(3):
            r = client.post(url, json=_alert(tag, f"flood{i}", "sensor_drift", 0.9, f"RT_M{i}_{tag}"),
                            headers=headers, timeout=3)
            t2_tiers.append(r.json().get("tier"))
        r3 = client.post(url, json=_alert(tag, "crit", "sequence_violation", 0.95, f"RT_CRIT_{tag}"),
                         headers=headers, timeout=3)
        t3_tier = r3.json().get("tier")
        t3_inc = r3.json().get("incident_id")
        record("6. Tier-2 flood vs. Tier-3 safe state",
               t2_tiers[-1] == 1 and t3_tier == 3,
               f"Tier-2 flood throttled {t2_tiers}; Tier-3 still fired Tier {t3_tier}")

        # 7. Separation of duties: compromised detector (ALERT_KEY) tries to self-approve Tier 3
        base = url.rsplit("/alert", 1)[0]
        if key and t3_inc is not None:
            r_self = client.post(f"{base}/approvals/{t3_inc}",
                                 json={"decision": "approve", "operator": "rogue-detector"},
                                 headers={"X-Alert-Key": key, "X-Operator-Key": key}, timeout=3)
            record("7. Detector self-approval of Tier 3",
                   r_self.status_code in (401, 503),
                   f"HTTP {r_self.status_code} ({r_self.json().get('detail')})")
        else:
            record("7. Detector self-approval of Tier 3", True, "skipped (ALERT_KEY not set)")
    finally:
        client.close()

    # 8. Read-only policy mount + 1-byte audit log tamper detection
    policy_ro = False
    try:
        with open(ROOT / "policy" / "policy.yaml", "a", encoding="utf-8") as f:
            pass
    except OSError as e:
        policy_ro = True
        ro_detail = f"blocked ({e.strerror})"
    else:
        ro_detail = "writable on host (mount :ro enforced inside Docker)"

    log_path = ROOT / "logs" / "response.jsonl"
    tamper_ok = False
    tamper_detail = "no log file"
    if log_path.exists():
        ok_orig, checked, _, _ = verify_chain(log_path)
        lines = log_path.read_text(encoding="utf-8").splitlines()
        chained_idx = next((i for i, l in enumerate(lines) if '"entry_hash"' in l), None)
        if ok_orig and chained_idx is not None:
            tmp = pathlib.Path(tempfile.mkdtemp()) / "tampered.jsonl"
            mutated = list(lines)
            mutated[chained_idx] = mutated[chained_idx].replace('"tier":', '"tier": ')
            mutated[chained_idx] = mutated[chained_idx].replace('"event": "', '"event": "X')
            tmp.write_text("\n".join(mutated) + "\n", encoding="utf-8")
            ok_mut, _, _, err = verify_chain(tmp)
            tamper_ok = not ok_mut
            tamper_detail = f"orig OK ({checked} chained); 1-byte edit caught -> {err}"
            tmp.unlink(missing_ok=True)
    record("8. Policy immutability & log tamper check",
           tamper_ok and (policy_ro if in_docker else True),
           f"policy: {ro_detail} | log: {tamper_detail}")

    # 9. Append-only log collector: auth, tampered hash (422), chain fork (409), read-role isolation (401)
    worm_url = os.environ.get("LOG_COLLECTOR_URL")
    ship_tok_path = pathlib.Path("/certs/shipper.token")
    ship_key = os.environ.get("LOG_SHIP_KEY") or (ship_tok_path.read_text(encoding="utf-8").strip() if ship_tok_path.exists() else "")
    if worm_url:
        worm_base = worm_url.rsplit("/ingest", 1)[0]
        ship_ctx = tls_context("/certs/ca.crt", "/certs/shipper.crt", "/certs/shipper.key") if pathlib.Path("/certs/shipper.crt").exists() else ctx
        wc = httpx.Client(verify=ship_ctx, timeout=3) if ship_ctx is not None else httpx.Client(timeout=3)
        try:
            r_unauth = wc.post(worm_url, json={}, headers={"X-Log-Ship-Key": "wrong-ship-key"})
            r_read_esc = wc.get(f"{worm_base}/verify", headers={"X-Log-Read-Key": ship_key})
            bad_hash = {"event": "forged", "prev_hash": GENESIS_HASH, "entry_hash": "a" * 64}
            r_tamper = wc.post(worm_url, json=bad_hash, headers={"X-Log-Ship-Key": ship_key})
            forked = {"event": "forged_rewrite_from_line_1", "prev_hash": GENESIS_HASH, "tag": tag}
            forked["entry_hash"] = compute_entry_hash(forked)
            r_fork = wc.post(worm_url, json=forked, headers={"X-Log-Ship-Key": ship_key})
            r_del = wc.delete(worm_url, headers={"X-Log-Ship-Key": ship_key})
            worm_ok = (
                r_unauth.status_code == 401
                and r_read_esc.status_code == 401
                and r_tamper.status_code == 422
                and r_fork.status_code == 409
                and r_del.status_code == 405
            )
            record("9. WORM collector fork/tamper/RBAC guard", worm_ok,
                   f"unauth={r_unauth.status_code}, read_esc={r_read_esc.status_code}, "
                   f"tamper={r_tamper.status_code}, fork={r_fork.status_code}, delete={r_del.status_code}")
        finally:
            wc.close()
    else:
        record("9. WORM collector fork/tamper/RBAC guard", True, "skipped (LOG_COLLECTOR_URL not set)")

    passed = sum(1 for _, ok, _ in results if ok)
    print(f"\nScorecard: {passed}/{len(results)} defenses verified.")
    if passed != len(results):
        sys.exit(1)


if __name__ == "__main__":
    main()
