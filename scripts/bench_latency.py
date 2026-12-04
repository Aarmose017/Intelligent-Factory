"""Benchmark live HTTP/mTLS end-to-end RTT and internal decision_ms against factory cycle time.

    docker compose exec receiver python scripts/bench_latency.py [count]
"""
from datetime import datetime, timezone
import json
import os
import pathlib
import sys
import time
import uuid

import httpx

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine.tls import tls_context


def _pct(sorted_vals, p):
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(round((p / 100.0) * (len(sorted_vals) - 1))))
    return sorted_vals[idx]


def main(n=200):
    if n < 1:
        sys.exit("count must be >= 1")
    in_docker = pathlib.Path("/certs/ca.crt").exists()
    url = os.environ.get("ALERT_URL", "https://127.0.0.1:8000/alert" if in_docker else "http://127.0.0.1:8000/alert")
    key = os.environ.get("ALERT_KEY", "")
    ca = os.environ.get("TLS_CA_CERT", "/certs/ca.crt" if in_docker else None)
    cert = os.environ.get("TLS_CLIENT_CERT", "/certs/detector.crt" if in_docker else None)
    ckey = os.environ.get("TLS_CLIENT_KEY", "/certs/detector.key" if in_docker else None)

    ctx = tls_context(ca, cert, ckey)
    headers = {"X-Alert-Key": key} if key else {}
    tag = uuid.uuid4().hex[:6]
    ids = set()
    rtts = []

    client = httpx.Client(verify=ctx) if ctx is not None else httpx.Client()
    try:
        # Warm up TLS session + FastAPI threadpool before timed samples.
        for i in range(5):
            ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            client.post(url, json={"schema_version": "1.0", "alert_id": f"warm-{tag}-{i}",
                                   "emitted_at": ts, "observed_at": ts, "incident_class": "sensor_drift",
                                   "confidence": 0.5, "affected_subsystem": "BENCH_WARM"},
                        headers=headers, timeout=5)
        for i in range(n):
            aid = f"bench-{tag}-{i}"
            ids.add(aid)
            ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            payload = {
                "schema_version": "1.0",
                "alert_id": aid,
                "emitted_at": ts,
                "observed_at": ts,
                "incident_class": "sensor_drift",
                "confidence": 0.5,
                "affected_subsystem": f"BENCH_{i % 20}",
            }
            t0 = time.perf_counter()
            r = client.post(url, json=payload, headers=headers, timeout=5)
            rtts.append((time.perf_counter() - t0) * 1000)
            assert r.status_code == 200, f"unexpected {r.status_code}: {r.text}"
    finally:
        client.close()

    # Pull internal decision_ms for these exact alert_ids from logs/response.jsonl.
    decision_ms = []
    log_path = ROOT / "logs" / "response.jsonl"
    if log_path.exists():
        for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("alert_id") in ids and isinstance(row.get("decision_ms"), (int, float)):
                decision_ms.append(row["decision_ms"])

    rtts.sort()
    decision_ms.sort()
    p50_rtt, p95_rtt, p99_rtt, max_rtt = _pct(rtts, 50), _pct(rtts, 95), _pct(rtts, 99), max(rtts)
    p50_dec = _pct(decision_ms, 50)
    p95_dec = _pct(decision_ms, 95)
    p99_dec = _pct(decision_ms, 99)
    max_dec = max(decision_ms) if decision_ms else 0.0

    print(f"=== Live Latency Benchmark ({n} alerts over {'mTLS' if ctx else 'HTTP'} -> {url}) ===")
    print(f"  End-to-end RTT (ms):   p50={p50_rtt:6.2f}  p95={p95_rtt:6.2f}  p99={p99_rtt:6.2f}  max={max_rtt:6.2f}")
    if decision_ms:
        print(f"  Internal decision_ms:  p50={p50_dec:6.2f}  p95={p95_dec:6.2f}  p99={p99_dec:6.2f}  max={max_dec:6.2f}  (n={len(decision_ms)})")
    print(f"  Budget vs 800 ms single-line cycle:   p99 RTT = {p99_rtt / 800 * 100:.2f}% | p99 decision = {p99_dec / 800 * 100:.2f}%")
    print(f"  Budget vs 500 ms parallel-line cycle: p99 RTT = {p99_rtt / 500 * 100:.2f}% | p99 decision = {p99_dec / 500 * 100:.2f}%")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 200)
