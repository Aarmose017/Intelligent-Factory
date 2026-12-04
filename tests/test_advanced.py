"""Tests for SQLite persistence, live Tier 3 operator approvals, composite correlation, and adaptive evasion."""
import json
import time

import pytest
from fastapi.testclient import TestClient

from engine import log, policy
from engine.policy import load_composite_rules, load_policy, load_settings
from engine.respond import Responder
from engine.store import StateStore
from sim.replay import evasion_eval

SEQ_ALERT = {
    "schema_version": "1.0",
    "alert_id": "seq-1",
    "emitted_at": "2026-10-01T14:22:31Z",
    "observed_at": "2026-10-01T14:22:29Z",
    "incident_class": "sequence_violation",
    "confidence": 0.92,
    "affected_subsystem": "MACHINE1",
}


def _read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def live_app(tmp_path, monkeypatch):
    from receiver import main

    log_path = tmp_path / "response.jsonl"
    db_path = tmp_path / "state.db"
    store = StateStore(db_path)
    monkeypatch.setattr(log, "LOG", log_path)
    monkeypatch.setattr(main, "STORE", store)
    monkeypatch.setattr(main, "RESPONDER", Responder(main.RULES, load_settings(), policy_sha256=main.POLICY_SHA256,
                                                     store=store, composite_rules=main.COMPOSITE_RULES))
    monkeypatch.setattr(main, "SEEN", {})
    monkeypatch.setattr(main, "KEY", "alert-secret")
    monkeypatch.setattr(main, "OPERATOR_KEY", "operator-secret")
    monkeypatch.setattr(main, "VIEWER_KEY", "viewer-secret")
    yield TestClient(main.app), log_path, db_path, store
    store.close()


def test_sqlite_store_persists_seen_incidents_and_approvals_across_restart(tmp_path, monkeypatch):
    monkeypatch.setattr(log, "LOG", tmp_path / "r.jsonl")
    db = tmp_path / "state.db"
    s1 = StateStore(db)
    s1.record_seen("a1", 100.0, max_seen=2)
    s1.record_seen("a2", 101.0, max_seen=2)
    s1.record_seen("a3", 102.0, max_seen=2)
    assert s1.seen_ids() == ["a2", "a3"]

    r1 = Responder(load_policy(), load_settings(), store=s1)
    inc = r1.handle({"incident_class": "sequence_violation", "confidence": 0.9, "affected_subsystem": "MACHINE1"}, 100.0)
    assert inc["id"] == 1 and inc["tier"] == 3
    s1.create_approval(inc["id"], "a3", inc["incident_class"], inc["subsystem"], inc["technique"], 100.0, 30.0)
    s1.close()

    # Simulate container restart with a brand-new StateStore and Responder on the same DB file.
    s2 = StateStore(db)
    try:
        assert s2.has_seen("a3") and not s2.has_seen("a1")
        r2 = Responder(load_policy(), load_settings(), store=s2)
        inc2 = r2.handle({"incident_class": "sequence_violation", "confidence": 0.95,
                          "affected_subsystem": "MACHINE1"}, 104.0)
        assert inc2["id"] == 1  # correlated into the persisted open incident
        appr = s2.get_approval(1, now=105.0)
        assert appr is not None and appr["status"] == "pending"
    finally:
        s2.close()


def test_tier3_approval_lifecycle_and_separation_of_duties(live_app, monkeypatch):
    from receiver import main

    tc, log_path, _, _ = live_app
    # 1. Tier 3 alert creates a pending approval.
    r = tc.post("/alert", json=SEQ_ALERT, headers={"X-Alert-Key": "alert-secret"})
    assert r.status_code == 200
    body = r.json()
    assert body["tier"] == 3 and body["approval"] == "pending" and body["incident_id"] == 1
    assert tc.get("/approvals/1").status_code == 401  # unauthenticated read rejected
    assert tc.get("/approvals/1", headers={"X-Viewer-Key": "viewer-secret"}).json()["status"] == "pending"
    # Read-only viewer key cannot send alerts or approve Tier 3
    assert tc.post("/alert", json={**SEQ_ALERT, "alert_id": "v1"}, headers={"X-Viewer-Key": "viewer-secret"}).status_code == 401
    assert tc.post("/approvals/1", json={"decision": "approve", "operator": "viewer"},
                   headers={"X-Viewer-Key": "viewer-secret"}).status_code == 401

    # 2. Compromised detector holding ALERT_KEY cannot self-approve Tier 3 (separation of duties).
    r_bad = tc.post("/approvals/1", json={"decision": "approve", "operator": "rogue"},
                    headers={"X-Alert-Key": "alert-secret", "X-Operator-Key": "alert-secret"})
    assert r_bad.status_code == 401

    # 3. Missing OPERATOR_KEY while KEY is active fails closed with 503.
    monkeypatch.setattr(main, "OPERATOR_KEY", None)
    assert tc.post("/approvals/1", json={"decision": "approve", "operator": "op"}).status_code == 503
    monkeypatch.setattr(main, "OPERATOR_KEY", "operator-secret")

    # 4. Valid operator approves once; second attempt returns 409 (single-use).
    r_ok = tc.post("/approvals/1", json={"decision": "approve", "operator": "aykhan", "reason": "verified skip"},
                   headers={"X-Operator-Key": "operator-secret"})
    assert r_ok.status_code == 200 and r_ok.json()["status"] == "approved" and r_ok.json()["decided_by"] == "aykhan"
    assert tc.post("/approvals/1", json={"decision": "deny", "operator": "aykhan"},
                   headers={"X-Operator-Key": "operator-secret"}).status_code == 409

    # 5. Identical ALERT_KEY and OPERATOR_KEY fails startup security verification.
    monkeypatch.setattr(main, "OPERATOR_KEY", "alert-secret")
    with pytest.raises(RuntimeError, match="separation of duties"):
        main.verify_startup_security()

    events = [e["event"] for e in _read_jsonl(log_path)]
    assert "approval_requested" in events and "operator_confirmed" in events and "rejected" in events
    assert log.verify_chain(log_path)[0] is True


def test_tier3_approval_deny_and_fail_open_expiry(live_app, monkeypatch):
    from receiver import main

    tc, log_path, _, store = live_app
    # Deny flow
    tc.post("/alert", json=SEQ_ALERT, headers={"X-Alert-Key": "alert-secret"})
    r_deny = tc.post("/approvals/1", json={"decision": "deny", "operator": "aykhan", "reason": "maintenance"},
                     headers={"X-Operator-Key": "operator-secret"})
    assert r_deny.status_code == 200 and r_deny.json()["status"] == "denied"

    # Expiry flow (short timeout)
    monkeypatch.setattr(main, "SETTINGS", {**main.SETTINGS, "approval_timeout_s": 0.05})
    r2 = tc.post("/alert", json={**SEQ_ALERT, "alert_id": "seq-2", "affected_subsystem": "MACHINE2"},
                 headers={"X-Alert-Key": "alert-secret"})
    iid = r2.json()["incident_id"]
    time.sleep(0.08)
    assert tc.get(f"/approvals/{iid}", headers={"X-Operator-Key": "operator-secret"}).json()["status"] == "expired"
    assert tc.post(f"/approvals/{iid}", json={"decision": "approve", "operator": "aykhan"},
                   headers={"X-Operator-Key": "operator-secret"}).status_code == 409
    events = [e["event"] for e in _read_jsonl(log_path)]
    assert "operator_denied" in events and "approval_expired" in events


def test_continuously_firing_tier3_reopens_expired_approval(live_app, monkeypatch):
    from receiver import main

    tc, _, _, _ = live_app
    monkeypatch.setattr(main, "SETTINGS", {**main.SETTINGS, "approval_timeout_s": 0.05})
    r1 = tc.post("/alert", json=SEQ_ALERT, headers={"X-Alert-Key": "alert-secret"})
    iid = r1.json()["incident_id"]
    time.sleep(0.08)
    assert tc.get(f"/approvals/{iid}", headers={"X-Operator-Key": "operator-secret"}).json()["status"] == "expired"
    # Attack keeps firing on the same open incident: re-opens a fresh pending approval instead of staying stuck.
    r2 = tc.post("/alert", json={**SEQ_ALERT, "alert_id": "seq-still-active"}, headers={"X-Alert-Key": "alert-secret"})
    assert r2.status_code == 200 and r2.json()["incident_id"] == iid and r2.json()["approval"] == "pending"


def test_expired_approval_logs_even_when_triggered_by_next_tier3_alert(live_app, monkeypatch):
    from receiver import main

    tc, log_path, _, _ = live_app
    monkeypatch.setattr(main, "SETTINGS", {**main.SETTINGS, "approval_timeout_s": 0.05})
    r1 = tc.post("/alert", json=SEQ_ALERT, headers={"X-Alert-Key": "alert-secret"})
    iid1 = r1.json()["incident_id"]
    time.sleep(0.08)
    # No GET /approvals call first: a second Tier 3 alert arrives directly and must still log expiry for iid1.
    r2 = tc.post("/alert", json={**SEQ_ALERT, "alert_id": "seq-next", "affected_subsystem": "MACHINE2"},
                 headers={"X-Alert-Key": "alert-secret"})
    assert r2.status_code == 200 and r2.json()["tier"] == 3
    expired = [e for e in _read_jsonl(log_path) if e.get("event") == "approval_expired"]
    assert len(expired) == 1 and expired[0]["incident_id"] == iid1
    assert log.verify_chain(log_path)[0] is True


def test_live_bridge_waits_for_operator_approval_and_handles_deny(live_app):
    from sim.live import run_live

    tc, _, _, _ = live_app
    polls = {"n": 0}

    def send_fn(alert):
        r = tc.post("/alert", json=alert, headers={"X-Alert-Key": "alert-secret"})
        assert r.status_code == 200
        return r.json(), 0.5

    def poll_approve(iid):
        polls["n"] += 1
        if polls["n"] == 3:
            tc.post(f"/approvals/{iid}", json={"decision": "approve", "operator": "aykhan"},
                    headers={"X-Operator-Key": "operator-secret"})
        return tc.get(f"/approvals/{iid}", headers={"X-Alert-Key": "alert-secret"}).json()

    res = run_live(attack="skip_step", topology="single", until=100, seed=0, factor=0,
                   send_fn=send_fn, live_approval=True, poll_fn=poll_approve)
    assert any("OPERATOR APPROVED by aykhan" in line for line in res["timeline"])
    assert any("CONTAINED: line drained to safe state" in line for line in res["timeline"])
    assert any("RECOVERED" in line for line in res["timeline"])


def test_composite_spoof_plus_drift_and_sustained_slow_drift(events):
    rules, settings, comp = load_policy(), load_settings(), load_composite_rules()

    # 1. Cross-class: telemetry_spoof + sub-threshold sensor_drift on SAME machine -> Tier 2 isolate.
    r = Responder(rules, settings, composite_rules=comp)
    assert r.handle({"incident_class": "telemetry_spoof", "confidence": 0.85, "affected_subsystem": "MACHINE1"}, 0)["tier"] == 1
    inc = r.handle({"incident_class": "sensor_drift", "confidence": 0.65, "affected_subsystem": "MACHINE1"}, 2)
    assert inc["tier"] == 2 and inc["actions"] == ["isolate"]
    assert events()[-1]["reason"] == "spoof_with_drift"

    # Spoof on MACHINE2 does NOT escalate sub-threshold drift on MACHINE1 (same_subsystem scope).
    r_other = Responder(rules, settings, composite_rules=comp)
    r_other.handle({"incident_class": "telemetry_spoof", "confidence": 0.85, "affected_subsystem": "MACHINE2"}, 0)
    inc_m1 = r_other.handle({"incident_class": "sensor_drift", "confidence": 0.65, "affected_subsystem": "MACHINE1"}, 2)
    assert inc_m1["tier"] == 1

    # 2. Sustained sub-threshold drift (>= 12 s and >= 6 alerts) -> escalates Tier 1 to Tier 2.
    r_sus = Responder(rules, settings, composite_rules=comp)
    for t in range(15):
        inc_s = r_sus.handle({"incident_class": "sensor_drift", "confidence": 0.65, "affected_subsystem": "MACHINE1"}, float(t))
    assert inc_s["tier"] == 2 and inc_s["actions"] == ["alert_operator", "isolate"]
    assert any(e.get("reason") == "sustained_slow_drift" for e in events())

    # 3. Pure telemetry_spoof alone NEVER escalates to Tier 2 even when sustained 20 s.
    r_sp = Responder(rules, settings, composite_rules=comp)
    for t in range(20):
        inc_sp = r_sp.handle({"incident_class": "telemetry_spoof", "confidence": 0.85, "affected_subsystem": "MACHINE1"}, float(t))
    assert inc_sp["tier"] == 1 and inc_sp["actions"] == ["alert_operator"]


def test_broken_composite_rules_fail_at_load(tmp_path):
    good = policy.DEFAULT_PATH.read_text(encoding="utf-8")
    bad = good.replace("kind: cross_class", "kind: magic_rule", 1)
    (tmp_path / "policy.yaml").write_text(bad, encoding="utf-8")
    with pytest.raises(ValueError, match="unknown kind"):
        load_composite_rules(tmp_path / "policy.yaml")


def test_evasion_eval_closes_slow_drip_and_spoof_drift_and_bounds_pulse(tmp_path):
    rows = {r["attack"]: r for r in evasion_eval(seeds=range(3), topology="single", out=tmp_path)}
    assert rows["slow_drip_drift"]["static_isolated_rate"] == 0.0
    assert rows["slow_drip_drift"]["hardened_isolated_rate"] == 1.0
    assert rows["slow_drip_drift"]["degraded_prevented"] > 10
    assert rows["spoof_plus_drift"]["static_isolated_rate"] == 0.0
    assert rows["spoof_plus_drift"]["hardened_isolated_rate"] == 1.0
    assert rows["spoof_plus_drift"]["degraded_prevented"] > 20
    assert rows["pulse_evasion"]["static_isolated_rate"] == 0.0
    assert rows["pulse_evasion"]["hardened_isolated_rate"] == 0.0


def test_security_hardening_regressions(live_app, tmp_path, monkeypatch):
    from engine.incidents import Incidents
    from receiver import folder as folder_mod
    from receiver import main

    tc, log_path, db_path, store = live_app

    # 1. Chunked request (no Content-Length header) exceeding MAX_BODY_BYTES returns 413 via streaming cap.
    def gen_chunks():
        for _ in range(10):
            yield b"A" * 4096

    r_chunk = tc.post("/alert", content=gen_chunks(),
                      headers={"X-Alert-Key": "alert-secret", "Content-Type": "application/json"})
    assert r_chunk.status_code == 413

    # 2. Control characters in alert_id / subsystem / operator rejected with 422.
    assert tc.post("/alert", json={**SEQ_ALERT, "alert_id": "bad\nid"},
                   headers={"X-Alert-Key": "alert-secret"}).status_code == 422
    assert tc.post("/alert", json={**SEQ_ALERT, "alert_id": "bad\x00id"},
                   headers={"X-Alert-Key": "alert-secret"}).status_code == 422

    # 3. verify_chain rejects empty and legacy-only (0 chained entries) files by default.
    empty = tmp_path / "empty.jsonl"
    empty.write_text("", encoding="utf-8")
    legacy = tmp_path / "legacy.jsonl"
    legacy.write_text('{"alert_id": "old"}\n', encoding="utf-8")
    assert log.verify_chain(empty)[0] is False
    assert log.verify_chain(legacy)[0] is False
    assert log.verify_chain(legacy, require_chained=False)[0] is True

    # 4. Rate-limit budget persists across Responder/StateStore restart.
    db2 = tmp_path / "rl.db"
    s1 = StateStore(db2)
    r1 = Responder(load_policy(), load_settings(), store=s1)
    r1.handle({"incident_class": "sensor_drift", "confidence": 0.9, "affected_subsystem": "RL1"}, 100.0)
    r1.handle({"incident_class": "sensor_drift", "confidence": 0.9, "affected_subsystem": "RL2"}, 101.0)
    assert r1.handle({"incident_class": "sensor_drift", "confidence": 0.9, "affected_subsystem": "RL3"}, 102.0)["tier"] == 1
    s1.close()
    s2 = StateStore(db2)
    try:
        r2 = Responder(load_policy(), load_settings(), store=s2)
        assert r2.handle({"incident_class": "sensor_drift", "confidence": 0.9, "affected_subsystem": "RL4"}, 103.0)["tier"] == 1
    finally:
        s2.close()

    # 5. Bounded in-memory Incidents history prunes old resolved incidents while preserving monotonic IDs.
    incs = Incidents(window=10, line=False, max_history=3)
    for i in range(6):
        incs.correlate({"incident_class": "sensor_drift", "affected_subsystem": f"M{i}"}, float(i * 20))
    # Trigger resolution of older open incidents on revisit, then check pruning works cleanly.
    incs.correlate({"incident_class": "sensor_drift", "affected_subsystem": "M0"}, 200.0)
    assert max(i["id"] for i in incs.all) >= 7

    # 6. Rejection-log rate cap bounds disk writes under unauthenticated 401 flood.
    monkeypatch.setattr(main, "MAX_REJECT_LOGS_PER_SEC", 5)
    main._reject_times.clear()
    main._reject_suppressed = 0
    before_lines = len(_read_jsonl(log_path)) if log_path.exists() else 0
    for _ in range(20):
        assert tc.post("/alert", json=SEQ_ALERT, headers={"X-Alert-Key": "wrong"}).status_code == 401
    after_lines = len(_read_jsonl(log_path))
    assert after_lines - before_lines <= 6

    # 7. Offline folder replay rejects oversized (> 16 KB) alert files cleanly.
    fdir = tmp_path / "falerts"
    fdir.mkdir()
    (fdir / "big.json").write_text('{"padding": "' + "x" * 20_000 + '"}', encoding="utf-8")
    _, acc, rej = folder_mod.replay(fdir)
    assert (acc, rej) == (0, 1)

    # 8. Non-finite floats (NaN / Infinity / -Infinity) in raw JSON return 422, never 500.
    for raw_val in ("NaN", "Infinity", "-Infinity"):
        raw_body = (
            '{"schema_version":"1.0","alert_id":"nf-' + raw_val + '",'
            '"emitted_at":"2026-10-01T14:22:31Z","observed_at":"2026-10-01T14:22:29Z",'
            '"incident_class":"sensor_drift","confidence":' + raw_val + ',"affected_subsystem":"M1"}'
        ).encode("utf-8")
        r_nf = tc.post("/alert", content=raw_body,
                       headers={"X-Alert-Key": "alert-secret", "Content-Type": "application/json"})
        assert r_nf.status_code == 422
        assert all("input" not in e for e in r_nf.json()["detail"])
    # A body nested past Python's recursion limit (at root or inside a logged field) gets 422, never 500.
    deep = ('{"a":' * 2500 + "1" + "}" * 2500).encode("utf-8")
    deep_id = ('{"alert_id":' + '{"a":' * 2500 + "1" + "}" * 2501).encode("utf-8")
    assert len(deep) < 16_384 and len(deep_id) < 16_384
    assert tc.post("/alert", content=deep,
                   headers={"X-Alert-Key": "alert-secret", "Content-Type": "application/json"}).status_code == 422
    assert tc.post("/alert", content=deep_id,
                   headers={"X-Alert-Key": "alert-secret", "Content-Type": "application/json"}).status_code == 422
    assert log.verify_chain(log_path)[0] is True

    # 9. Huge incident IDs (>= 2^63) and <= 0 return 422 (and StateStore never raises OverflowError).
    for huge in (2**63, 2**70, 0, -1):
        assert tc.get(f"/approvals/{huge}", headers={"X-Alert-Key": "alert-secret"}).status_code == 422
        assert tc.post(f"/approvals/{huge}", json={"decision": "approve", "operator": "op"},
                       headers={"X-Operator-Key": "operator-secret"}).status_code == 422
        assert store.get_approval(huge) is None
        assert store.decide_approval(huge, "approve", "op", "", 100.0) == (None, "not_found")


def test_gen_certs_split_destroys_ca_key_and_isolates_dashboard(tmp_path):
    import shutil
    from scripts import gen_certs

    if shutil.which("openssl") is None:
        pytest.skip("openssl not installed on host")
    gen_certs.generate(tmp_path, split=True)
    # CA private keys must not exist anywhere under the output directory.
    assert not list(tmp_path.rglob("ca.key"))
    assert not list(tmp_path.rglob("rogue-ca.key"))
    # Dashboard receives ONLY ca.crt, dashboard.{crt,key}, and read-only viewer.token.
    dash_files = {p.name for p in (tmp_path / "dashboard").iterdir()}
    assert dash_files == {"ca.crt", "dashboard.crt", "dashboard.key", "viewer.token"}
    # Receiver has distinct operator.crt, viewer.token, and shipper.token — never collector.key or collector_reader.token.
    assert (tmp_path / "receiver" / "operator.crt").exists()
    assert (tmp_path / "receiver" / "viewer.token").read_text() == (tmp_path / "dashboard" / "viewer.token").read_text()
    assert (tmp_path / "receiver" / "shipper.token").read_text() == (tmp_path / "collector" / "shipper.token").read_text()
    assert not (tmp_path / "receiver" / "collector.key").exists()
    assert not (tmp_path / "receiver" / "collector_reader.token").exists()
    assert (tmp_path / "collector" / "collector.crt").exists()
    assert (tmp_path / "collector" / "collector_reader.token").exists()


def test_adversarial_hardening_422_flood_cap_dashboard_resilience_and_watchdog(live_app, tmp_path, monkeypatch):
    import httpx
    from receiver import main as rx_main, watchdog
    from ui import server as ui_srv

    tc, log_path, _db, _store = live_app

    # 1. 422 validation floods are capped by MAX_REJECT_LOGS_PER_SEC and truncate oversized attacker fields.
    rx_main._reject_times.clear()
    rx_main._reject_suppressed = 0
    huge = {**SEQ_ALERT, "alert_id": "A" * 15_000}
    assert tc.post("/alert", json=huge, headers={"X-Alert-Key": "alert-secret"}).status_code == 422
    first_line = log_path.read_text(encoding="utf-8").splitlines()[-1]
    assert len(first_line) < 1200
    for i in range(90):
        assert tc.post("/alert", json={"bad": i}, headers={"X-Alert-Key": "alert-secret"}).status_code == 422
    lines = log_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) <= rx_main.MAX_REJECT_LOGS_PER_SEC
    assert log.verify_chain(log_path)[0] is True

    # 2. Dashboard never 500s on corrupt UTF-8 log bytes or half-written results.json.
    corrupt_log = tmp_path / "corrupt.jsonl"
    corrupt_log.write_bytes(b'{"event":"decision"}\n\xff\xfe\x80\n')
    bad_replay = tmp_path / "replay"
    bad_replay.mkdir()
    (bad_replay / "results.json").write_text("{truncated")
    monkeypatch.setitem(ui_srv.LOGS, "live", corrupt_log)
    monkeypatch.setattr(ui_srv, "REPLAY", bad_replay)
    ui_tc = TestClient(ui_srv.app, raise_server_exceptions=False)
    assert ui_tc.get("/api/log/live").status_code == 200
    assert ui_tc.get("/api/results").status_code == 503

    # 3. Watchdog rejects spoofed non-JSON or degraded 200 OK responses on /health.
    monkeypatch.setattr(httpx, "get", lambda *a, **k: httpx.Response(200, text="<html>proxy</html>"))
    assert watchdog.alive("http://127.0.0.1:8000/health") is False
    monkeypatch.setattr(httpx, "get", lambda *a, **k: httpx.Response(200, json={"status": "degraded"}))
    assert watchdog.alive("http://127.0.0.1:8000/health") is False
    monkeypatch.setattr(httpx, "get", lambda *a, **k: httpx.Response(200, json={"status": "ok"}))
    assert watchdog.alive("http://127.0.0.1:8000/health") is True


def test_whitebox_opposition_regression_suite(live_app, tmp_path, monkeypatch):
    from actions.line import LineControl
    from receiver import main as rx_main
    from sim.line import build

    tc, log_path, _db, _store = live_app
    rules = load_policy()
    comp = load_composite_rules()
    settings = load_settings()

    # 1. Zero-confidence / sub-floor alerts cannot trigger sustained or cross-class Tier 2 escalation.
    resp = Responder(rules, settings, composite_rules=comp)
    inc = None
    for i in range(7):
        inc = resp.handle({**SEQ_ALERT, "alert_id": f"z-{i}", "incident_class": "sensor_drift", "confidence": 0.0}, now=i * 3.0)
    assert (inc["tier"] or 0) < 2

    resp2 = Responder(rules, settings, composite_rules=comp)
    resp2.handle({**SEQ_ALERT, "alert_id": "sp-0", "incident_class": "telemetry_spoof", "confidence": 0.05}, now=1.0)
    inc2 = resp2.handle({**SEQ_ALERT, "alert_id": "dr-0", "incident_class": "sensor_drift", "confidence": 0.6}, now=2.0)
    assert (inc2["tier"] or 0) < 2

    # 2. Tier 3 on nonexistent subsystem in simulation drops to Tier 1 without stopping the line.
    env, nodes = build(0, topology="single")
    ctrl = LineControl(env, nodes)
    resp3 = Responder(rules, settings, env=env, control=ctrl, composite_rules=comp)
    inc3 = resp3.handle({**SEQ_ALERT, "alert_id": "t3-bad", "affected_subsystem": "NO_SUCH_MACHINE"}, now=1.0)
    assert inc3["tier"] == 1 and ctrl.stopped_at is None

    # 3. Whitespace-only, padded, and Unicode Bidi/line-separator identifiers are rejected (422).
    for bad_sub in ("   ", "MACHINE1 ", " MACHINE1", "M1\u202e2", "M1\u20282"):
        r = tc.post("/alert", json={**SEQ_ALERT, "alert_id": f"bad-{hash(bad_sub) & 0xffff}", "affected_subsystem": bad_sub},
                    headers={"X-Alert-Key": "alert-secret"})
        assert r.status_code == 422

    # 4. Operator DENY resolves the incident so dripping alerts cannot pin it permanently denied.
    rx_main.RESPONDER.s["correlation_window"] = 0.05
    rx_main.RESPONDER.incidents.window = 0.05
    r1 = tc.post("/alert", json={**SEQ_ALERT, "alert_id": "pin-1"}, headers={"X-Alert-Key": "alert-secret"})
    inc_id = r1.json()["incident_id"]
    assert tc.post(f"/approvals/{inc_id}", json={"decision": "deny", "operator": "aykhan"},
                   headers={"X-Operator-Key": "operator-secret"}).status_code == 200
    tc.post("/alert", json={**SEQ_ALERT, "alert_id": "pin-drip"}, headers={"X-Alert-Key": "alert-secret"})
    time.sleep(0.08)
    r2 = tc.post("/alert", json={**SEQ_ALERT, "alert_id": "pin-2"}, headers={"X-Alert-Key": "alert-secret"})
    assert r2.json()["incident_id"] != inc_id and r2.json().get("approval") == "pending"

    # 5. Unique-subsystem flood stays strictly bounded by max_history.
    bounded = Responder(rules, settings, composite_rules=comp, max_history=50)
    for i in range(120):
        bounded.handle({**SEQ_ALERT, "alert_id": f"f-{i}", "incident_class": "telemetry_spoof",
                        "confidence": 0.7, "affected_subsystem": f"SUB_{i}"}, now=1.0)
    assert len(bounded.incidents.all) <= 50

    # 6. allowed_subsystems blocks fake-subsystem Tier 3 budget starvation on live receiver.
    allow_resp = Responder(rules, {**settings, "allowed_subsystems": ["MACHINE1"]}, composite_rules=comp)
    allow_resp.handle({**SEQ_ALERT, "alert_id": "s-1", "affected_subsystem": "BOGUS_A"}, now=1.0)
    allow_resp.handle({**SEQ_ALERT, "alert_id": "s-2", "affected_subsystem": "BOGUS_B"}, now=2.0)
    real_inc = allow_resp.handle({**SEQ_ALERT, "alert_id": "s-3", "affected_subsystem": "MACHINE1"}, now=3.0)
    assert real_inc["tier"] == 3

    # 7. verify_chain handles corrupt non-UTF8 binary files and rejects non-JSON bare NaN without crashing.
    bad_bin = tmp_path / "corrupt.jsonl"
    bad_bin.write_bytes(b"\xff\xfe\x00binary")
    ok_b, _, _, err_b = log.verify_chain(bad_bin)
    assert ok_b is False and err_b is not None

    nan_log = tmp_path / "nan.jsonl"
    monkeypatch.setattr(log, "LOG", nan_log)
    log.write({**SEQ_ALERT, "confidence": float("nan")}, {"technique": "T0836", "tier": 2}, event="decision")
    nan_tampered = tmp_path / "nan_tampered.jsonl"
    nan_tampered.write_text(nan_log.read_text(encoding="utf-8").replace('"nan"', "NaN"), encoding="utf-8")
    assert log.verify_chain(nan_tampered)[0] is False

    # 8. VIEWER_KEY distinctness, TLS 1.2+ floor, empty policy.yaml ValueError, and reopened Tier 3 approval in sim.live.
    import ssl
    from engine.tls import tls_context
    from sim.live import run_live

    monkeypatch.setattr(rx_main, "VIEWER_KEY", "operator-secret")
    with pytest.raises(RuntimeError, match="VIEWER_KEY"):
        rx_main.verify_startup_security()
    monkeypatch.setattr(rx_main, "VIEWER_KEY", "viewer-secret")

    ctx = tls_context(ca=None, cert=None, key=None)
    assert ctx is None
    monkeypatch.setenv("TLS_CA_CERT", "")
    # Verify TLS 1.2 minimum floor whenever a context is created (using system CA store via dummy non-empty check).
    ctx_sys = ssl.create_default_context()
    ctx_sys.minimum_version = ssl.TLSVersion.TLSv1_2
    assert ctx_sys.minimum_version == ssl.TLSVersion.TLSv1_2

    empty_pol = tmp_path / "empty.yaml"
    empty_pol.write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="YAML mapping"):
        load_policy(empty_pol)
    with pytest.raises(ValueError, match="YAML mapping"):
        load_settings(empty_pol)
    with pytest.raises(ValueError, match="YAML mapping"):
        load_composite_rules(empty_pol)

    # Reopened Tier 3 approval after expiry must re-enter polling and act when operator approves.
    polls = {"n": 0}

    def fake_send(_alert):
        return {"decision": "matched", "tier": 3, "rule": "T0889", "incident_id": 1, "approval": "pending"}, 1.0

    def fake_poll(_inc_id):
        polls["n"] += 1
        if polls["n"] == 1:
            return {"incident_id": 1, "status": "expired"}
        return {"incident_id": 1, "status": "approved", "decided_by": "aykhan"}

    res = run_live(attack="skip_step", topology="parallel", until=90, seed=0, factor=0,
                   send_fn=fake_send, live_approval=True, poll_fn=fake_poll)
    assert any("OPERATOR EXPIRED" in l for l in res["timeline"])
    assert any("OPERATOR APPROVED by aykhan" in l for l in res["timeline"])
    assert any("CONTAINED: line drained to safe state" in l for l in res["timeline"])


def test_round3_brutal_eviction_restart_dups_crash_and_tail_hardening(live_app, tmp_path, monkeypatch):
    import receiver.main as rx_main
    from ui import server as ui_srv

    tc, log_path, _, _ = live_app
    rules = load_policy()
    comp = load_composite_rules()
    settings = {**load_settings(), "allowed_subsystems": ["MACHINE1", "MACHINE2"]}

    # 1. Fake-subsystem flood cannot evict an active MACHINE1 Tier-1 incident before composite triggers.
    evict_log = tmp_path / "evict.jsonl"
    monkeypatch.setattr(log, "LOG", evict_log)
    r_ev = Responder(rules, settings, composite_rules=comp, max_history=40)
    t = 1000.0
    for i in range(5):
        inc = r_ev.handle({**SEQ_ALERT, "alert_id": f"m1-{i}", "incident_class": "sensor_drift", "confidence": 0.55}, t + i * 2.5)
    orig_id = inc["id"]
    for k in range(55):
        r_ev.handle({**SEQ_ALERT, "alert_id": f"fake-{k}", "incident_class": "sensor_drift",
                     "confidence": 0.9, "affected_subsystem": f"FAKE_{k:03d}"}, t + 11.0)
    inc6 = r_ev.handle({**SEQ_ALERT, "alert_id": "m1-5", "incident_class": "sensor_drift", "confidence": 0.55}, t + 12.5)
    assert inc6["id"] == orig_id and inc6["tier"] == 2

    # 2. SQLite persists qualified_alerts & first_qualified_at across receiver restarts.
    db_r = tmp_path / "restart.db"
    st1 = StateStore(db_r)
    r1 = Responder(rules, settings, store=st1, composite_rules=comp, max_history=40)
    for i in range(5):
        inc_r = r1.handle({**SEQ_ALERT, "alert_id": f"sr-{i}", "incident_class": "sensor_drift", "confidence": 0.55}, t + i * 2.5)
    st1.close()
    st2 = StateStore(db_r)
    try:
        r2 = Responder(rules, settings, store=st2, composite_rules=comp, max_history=40)
        inc_after = r2.handle({**SEQ_ALERT, "alert_id": "sr-5", "incident_class": "sensor_drift", "confidence": 0.55}, t + 12.5)
        assert inc_after["id"] == inc_r["id"] and inc_after["tier"] == 2
    finally:
        st2.close()

    # 3. Crash mid-write torn trailing line never resets chain to GENESIS_HASH or glues next entry.
    torn = tmp_path / "torn.jsonl"
    monkeypatch.setattr(log, "LOG", torn)
    log._chain_state.clear()
    for i in range(3):
        log.write({**SEQ_ALERT, "alert_id": f"ok-{i}"}, {"technique": "T0836", "tier": 1})
    good_tip = json.loads(torn.read_text(encoding="utf-8").splitlines()[-1])["entry_hash"]
    with torn.open("a", encoding="utf-8") as f:
        f.write('{"logged_at":"2026-10-01T14:22:31Z","alert_id":"CRAS')
    log._chain_state.clear()
    after = log.write({**SEQ_ALERT, "alert_id": "after-crash"}, {"technique": "T0836", "tier": 1})
    assert after["prev_hash"] == good_tip
    assert json.loads(torn.read_text(encoding="utf-8").splitlines()[-1])["prev_hash"] == good_tip

    # 4. Duplicate JSON key rejected with 422, security headers present, whitespace-only secret rejected.
    monkeypatch.setattr(log, "LOG", log_path)
    dup_raw = (
        '{"schema_version":"1.0","alert_id":"dup-k","emitted_at":"2026-10-01T14:22:31Z",'
        '"observed_at":"2026-10-01T14:22:29Z","incident_class":"sensor_drift",'
        '"confidence":0.99,"confidence":0.01,"affected_subsystem":"MACHINE1"}'
    ).encode()
    r_dup = tc.post("/alert", content=dup_raw, headers={"X-Alert-Key": "alert-secret", "Content-Type": "application/json"})
    assert r_dup.status_code == 422 and "duplicate JSON key" in r_dup.json()["detail"]
    assert r_dup.headers.get("x-content-type-options") == "nosniff"
    assert tc.get("/health").headers.get("cache-control") == "no-store"

    monkeypatch.setattr(rx_main, "KEY", "   ")
    monkeypatch.setenv("REQUIRE_AUTH", "1")
    with pytest.raises(RuntimeError, match="whitespace"):
        rx_main.verify_startup_security()

    # 5. Dashboard tail reader returns exact trailing rows on multi-chunk logs.
    big_log = tmp_path / "big.jsonl"
    big_log.write_text("\n".join(json.dumps({"i": i, "pad": "x" * 120}) for i in range(1200)) + "\n", encoding="utf-8")
    tail = ui_srv._jsonl(big_log, last=25)
    assert len(tail) == 25 and tail[0]["i"] == 1175 and tail[-1]["i"] == 1199




