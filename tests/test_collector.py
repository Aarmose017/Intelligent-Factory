"""Unit, concurrency, and adversarial tests for the append-only log collector & shipper."""
import concurrent.futures
import json
import time

from fastapi.testclient import TestClient
import pytest

import collector.main as col
from engine import log
from engine.log import GENESIS_HASH, compute_entry_hash


def _make_chain(n):
    entries = []
    prev = GENESIS_HASH
    for i in range(n):
        e = {
            "logged_at": f"2026-10-01T14:22:{i:02d}Z",
            "event": "decision",
            "alert_id": f"w-{i}",
            "incident_class": "sensor_drift",
            "affected_subsystem": "MACHINE1",
            "tier": 2,
            "prev_hash": prev,
        }
        e["entry_hash"] = compute_entry_hash(e)
        prev = e["entry_hash"]
        entries.append(e)
    return entries


@pytest.fixture
def worm_app(tmp_path, monkeypatch):
    worm_dir = tmp_path / "worm"
    store = col.WormLogStore(worm_dir)
    monkeypatch.setattr(col, "STORE", store)
    monkeypatch.setattr(col, "SHIP_KEY", "ship-secret-key")
    monkeypatch.setattr(col, "READ_KEY", "read-secret-key")
    return TestClient(col.app, raise_server_exceptions=False), store, worm_dir


def test_worm_collector_appends_verifies_dedupes_and_survives_restart(worm_app):
    tc, store, worm_dir = worm_app
    chain = _make_chain(5)

    for e in chain:
        r = tc.post("/ingest", json=e, headers={"X-Log-Ship-Key": "ship-secret-key"})
        assert r.status_code == 200 and r.json()["status"] == "appended"

    # Retrying an already-stored entry succeeds idempotently without duplicating lines.
    dup = tc.post("/ingest", json=chain[2], headers={"X-Log-Ship-Key": "ship-secret-key"})
    assert dup.status_code == 200 and dup.json()["status"] == "duplicate_ok"
    assert dup.json()["entries"] == 5

    v = tc.get("/verify", headers={"X-Log-Read-Key": "read-secret-key"})
    assert v.status_code == 200
    assert v.json()["ok"] is True and v.json()["entries"] == 5 and v.json()["forks_detected"] == 0

    # Restarting WormLogStore reloads exact tip and count from disk and continues appending cleanly.
    reloaded = col.WormLogStore(worm_dir)
    assert reloaded.count == 5 and reloaded.last_hash == chain[-1]["entry_hash"]
    next_e = {"event": "decision", "alert_id": "w-5", "tier": 1, "prev_hash": reloaded.last_hash}
    next_e["entry_hash"] = compute_entry_hash(next_e)
    status, body = reloaded.ingest(next_e)
    assert status == 200 and body["entries"] == 6
    assert reloaded.verify()["ok"] is True


def test_worm_collector_blocks_tamper_rewrite_truncation_fork_and_rbac(worm_app):
    tc, store, worm_dir = worm_app
    chain = _make_chain(4)
    for e in chain:
        assert tc.post("/ingest", json=e, headers={"X-Log-Ship-Key": "ship-secret-key"}).status_code == 200

    # 1. Auth & separation of duties + strict WORM (no DELETE/PUT/PATCH).
    assert tc.post("/ingest", json=chain[0]).status_code == 401
    assert tc.post("/ingest", json=chain[0], headers={"X-Log-Ship-Key": "read-secret-key"}).status_code == 401
    assert tc.get("/verify").status_code == 401
    assert tc.get("/verify", headers={"X-Log-Read-Key": "ship-secret-key"}).status_code == 401
    assert tc.delete("/ingest", headers={"X-Log-Ship-Key": "ship-secret-key"}).status_code == 405
    assert tc.put("/ingest", json={}, headers={"X-Log-Ship-Key": "ship-secret-key"}).status_code == 405

    # 2. Tampered entry_hash (1 field modified without recomputing hash) -> 422.
    tampered = {**chain[0], "tier": 0}
    r_tamp = tc.post("/ingest", json=tampered, headers={"X-Log-Ship-Key": "ship-secret-key"})
    assert r_tamp.status_code == 422

    # 3. Compromised receiver wipes local log and starts a fresh valid chain from GENESIS_HASH -> 409 fork!
    forged_genesis = {"event": "decision", "alert_id": "forged-0", "tier": 0, "prev_hash": GENESIS_HASH}
    forged_genesis["entry_hash"] = compute_entry_hash(forged_genesis)
    r_wipe = tc.post("/ingest", json=forged_genesis, headers={"X-Log-Ship-Key": "ship-secret-key"})
    assert r_wipe.status_code == 409 and "fork" in r_wipe.json()["detail"]

    # 4. Compromised receiver truncates local log back to entry #1 and forks a new entry #2' -> 409 fork!
    forked_mid = {"event": "decision", "alert_id": "forged-mid", "tier": 0, "prev_hash": chain[1]["entry_hash"]}
    forked_mid["entry_hash"] = compute_entry_hash(forked_mid)
    r_mid = tc.post("/ingest", json=forked_mid, headers={"X-Log-Ship-Key": "ship-secret-key"})
    assert r_mid.status_code == 409

    # 5. Hostile payloads: bare NaN, 2500-deep JSON, non-UTF8, >16 KB oversize -> zero 5xx!
    for raw, want in (
        (b'{"prev_hash":"' + GENESIS_HASH.encode() + b'","entry_hash":"' + b"a" * 64 + b'","x":NaN}', 422),
        (('{"a":' * 2500 + '1' + '}' * 2500).encode(), 422),
        (b"\xff\xfe\x00not-json", 422),
        (b'{"pad":"' + b"A" * 20_000 + b'"}', 413),
    ):
        r = tc.post("/ingest", content=raw, headers={"X-Log-Ship-Key": "ship-secret-key", "Content-Type": "application/json"})
        assert r.status_code == want

    # 6. Original WORM chain of 4 entries stays completely intact and fork alarms were logged and hash-chained.
    ver = tc.get("/verify", headers={"X-Log-Read-Key": "read-secret-key"}).json()
    assert ver["ok"] is True and ver["entries"] == 4 and ver["forks_detected"] == 2
    alerts = [json.loads(l) for l in (worm_dir / "alerts.jsonl").read_text(encoding="utf-8").splitlines()]
    assert any(a["event"] == "chain_fork_detected" for a in alerts)
    assert log.verify_chain(worm_dir / "alerts.jsonl")[0] is True


def test_worm_collector_caps_alert_flood_and_startup_security(worm_app, monkeypatch):
    tc, _store, worm_dir = worm_app
    for i in range(90):
        r = tc.post("/ingest", json={"prev_hash": GENESIS_HASH, "entry_hash": "b" * 64, "i": i},
                    headers={"X-Log-Ship-Key": "ship-secret-key"})
        assert r.status_code == 422
    alert_lines = (worm_dir / "alerts.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(alert_lines) <= col.MAX_ALERT_LOGS_PER_SEC

    # Startup security enforces distinct keys when REQUIRE_AUTH=1.
    monkeypatch.setenv("REQUIRE_AUTH", "1")
    monkeypatch.setattr(col, "SHIP_KEY", "same-key")
    monkeypatch.setattr(col, "READ_KEY", "same-key")
    with pytest.raises(RuntimeError, match="distinct"):
        col.verify_startup_security()
    monkeypatch.setattr(col, "READ_KEY", None)
    with pytest.raises(RuntimeError, match="LOG_READ_KEY"):
        col.verify_startup_security()


def test_async_log_shipper_preserves_fifo_chain_order_and_fails_open(tmp_path, monkeypatch):
    worm_store = col.WormLogStore(tmp_path / "worm")
    monkeypatch.setattr(log, "LOG", tmp_path / "local.jsonl")

    def ship_to_store(_url, raw_bytes, _headers):
        entry = json.loads(raw_bytes.decode("utf-8"))
        status, _ = worm_store.ingest(entry)
        return status

    try:
        log.configure_shipper("https://mock-collector/ingest", key="k", post_fn=ship_to_store)

        def write_one(i):
            log.write({"alert_id": f"mt-{i}", "incident_class": "sensor_drift", "affected_subsystem": "MACHINE1"},
                      {"technique": "T0836", "tier": 2}, event="decision")

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
            list(pool.map(write_one, range(50)))

        assert log.flush_shipper(timeout=5.0) is True
        st = log.shipper_stats()
        assert st["shipped"] == 50 and st["forks"] == 0 and st["dropped"] == 0
        ver = worm_store.verify()
        assert ver["ok"] is True and ver["entries"] == 50

        # Outage recovery check: collector goes down during a2 & a3, then recovers -> zero dropped links, zero forks!
        outage = {"down": False}

        def flaky_post(_url, raw_bytes, _headers):
            if outage["down"]:
                return None
            entry = json.loads(raw_bytes.decode("utf-8"))
            status, _ = worm_store.ingest(entry)
            return status

        log.configure_shipper("https://flaky/ingest", key="k", post_fn=flaky_post,
                              retry_base_s=0.02, retry_max_s=0.05)
        outage["down"] = True
        t0 = time.perf_counter()
        log.write({"alert_id": "out-1", "incident_class": "sensor_drift", "affected_subsystem": "MACHINE1"},
                  {"technique": "T0836", "tier": 1}, event="decision")
        log.write({"alert_id": "out-2", "incident_class": "sensor_drift", "affected_subsystem": "MACHINE1"},
                  {"technique": "T0836", "tier": 1}, event="decision")
        elapsed_ms = (time.perf_counter() - t0) * 1000
        assert elapsed_ms < 250  # fail-open: never stalls local writes while collector is down
        time.sleep(0.08)
        outage["down"] = False  # collector comes back online -> buffered entries must flush in exact chain order!
        assert log.flush_shipper(timeout=3.0) is True
        st2 = log.shipper_stats()
        assert st2["shipped"] == 2 and st2["forks"] == 0 and st2["retries"] >= 1
        assert worm_store.verify()["ok"] is True and worm_store.verify()["entries"] == 52
        assert log.verify_chain(tmp_path / "local.jsonl")[0] is True
    finally:
        log.configure_shipper(None)


def test_worm_queue_overflow_self_heals_from_disk_and_logs_401_405_and_rejects_dup_keys(worm_app, tmp_path, monkeypatch):
    tc, store, worm_dir = worm_app

    # 1. Duplicate JSON keys rejected with 422; 401 & 405 attempts recorded into hash-chained alerts.jsonl.
    e0 = _make_chain(1)[0]
    raw_dup = (
        f'{{"alert_id":"evil","alert_id":"w-0","event":"decision","incident_class":"sensor_drift",'
        f'"affected_subsystem":"MACHINE1","tier":2,"logged_at":"2026-10-01T14:22:00Z",'
        f'"prev_hash":"{e0["prev_hash"]}","entry_hash":"{e0["entry_hash"]}"}}'
    ).encode()
    assert tc.post("/ingest", content=raw_dup, headers={"X-Log-Ship-Key": "ship-secret-key"}).status_code == 422
    assert tc.post("/ingest", json=e0, headers={"X-Log-Ship-Key": "wrong"}).status_code == 401
    assert tc.delete("/ingest", headers={"X-Log-Ship-Key": "ship-secret-key"}).status_code == 405
    alerts = [json.loads(l) for l in (worm_dir / "alerts.jsonl").read_text(encoding="utf-8").splitlines()]
    kinds = {a["event"] for a in alerts}
    assert {"tamper_rejected", "auth_rejected", "method_rejected"}.issubset(kinds)
    assert log.verify_chain(worm_dir / "alerts.jsonl")[0] is True

    # 2. Torn trailing line in alerts.jsonl does not reset alerts_last_hash on restart.
    good_alert_tip = alerts[-1]["entry_hash"]
    with (worm_dir / "alerts.jsonl").open("a", encoding="utf-8") as f:
        f.write('{"logged_at":"2026-10-01T00:00:00Z","event":"TORN')
    reloaded = col.WormLogStore(worm_dir)
    assert reloaded.alerts_last_hash == good_alert_tip

    # 3. Queue overflow during prolonged collector outage self-heals from local disk with zero forks!
    local_log = tmp_path / "overflow.jsonl"
    monkeypatch.setattr(log, "LOG", local_log)
    log._chain_state.clear()
    worm2 = col.WormLogStore(tmp_path / "worm2")
    down = {"flag": True}

    def flaky(_url, raw, _hdrs):
        if down["flag"]:
            return 503
        st, _ = worm2.ingest(json.loads(raw.decode("utf-8")))
        return st

    shipper = log._AsyncWormShipper(
        url="https://mock/ingest", max_queue=6, post_fn=flaky,
        retry_base_s=0.02, retry_max_s=0.05, log_path=local_log,
    )
    with log._ship_lock:
        log._shipper = shipper
    try:
        for i in range(20):
            log.write({"alert_id": f"ov-{i}"}, {"technique": "T0836", "tier": 1})
        down["flag"] = False
        for i in range(20, 25):
            log.write({"alert_id": f"post-{i}"}, {"technique": "T0836", "tier": 1})
        assert shipper.flush(timeout=4.0) is True
        st = shipper.stats()
        v = worm2.verify()
        assert v["ok"] is True and v["entries"] == 25 and st["forks"] == 0 and st["recovered_from_disk"] > 0
    finally:
        log.configure_shipper(None)
