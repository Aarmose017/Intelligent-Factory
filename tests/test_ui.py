import pytest
from fastapi.testclient import TestClient

from ui import server

client = TestClient(server.app)


def test_page_and_policy_are_served():
    r = client.get("/")
    assert r.status_code == 200
    assert r.headers.get("x-content-type-options") == "nosniff"
    assert r.headers.get("x-frame-options") == "DENY"
    assert r.headers.get("referrer-policy") == "no-referrer"
    assert "frame-ancestors 'none'" in (r.headers.get("content-security-policy") or "")
    assert client.get("/static/fonts/Mona-Sans.woff2").status_code == 200
    assert client.get("/static/fonts/Mona-Sans-OFL.txt").status_code == 200
    pol = client.get("/api/policy").json()
    assert pol["rules"] and pol["composite_rules"]


def test_only_named_logs_can_be_read():
    assert client.get("/api/log/..%2F..%2Fpolicy%2Fpolicy.yaml").status_code == 404
    assert client.get("/api/log/labels").status_code == 404
    assert client.get("/api/run", params={"attack": "../x", "seed": 0}).status_code == 422
    assert client.get("/api/run", params={"attack": "drift", "seed": 0, "topology": "../x"}).status_code == 422


def test_run_returns_events_and_attack_window(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "REPLAY", tmp_path)
    # two replays appended to one file: only the latest is shown
    (tmp_path / "drift-on-3-d30.jsonl").write_text('{"t": 23.0}\n{"t": 50.0}\n{"t": 23.0}\n{"t": 41.0}\n', encoding="utf-8")
    run = client.get("/api/run", params={"attack": "drift", "seed": 3, "delay": "30"}).json()
    assert run["events"] == [{"t": 23.0}, {"t": 41.0}]
    assert 15 <= run["window"][0] <= 45 and run["window"][1] - run["window"][0] == 40
    assert client.get("/api/run", params={"attack": "drift", "seed": 4, "delay": 30}).status_code == 404
    # parallel topology and new attack types resolve cleanly
    (tmp_path / "parallel-brute_force_io-on-1-d5.jsonl").write_text('{"t": 20.0}\n', encoding="utf-8")
    par = client.get("/api/run", params={"attack": "brute_force_io", "seed": 1, "delay": 5, "topology": "parallel"}).json()
    assert par["events"] == [{"t": 20.0}] and par["window"][1] - par["window"][0] == pytest.approx(30)


def test_receiver_down_reads_as_unreachable(monkeypatch):
    monkeypatch.setattr(server, "RECEIVER", "http://127.0.0.1:9")
    assert client.get("/api/health").json() == {"reachable": False}
    assert client.get("/api/approvals").json() == []


def test_jsonl_skips_a_half_written_line(tmp_path):
    log = tmp_path / "x.jsonl"
    log.write_text('{"a": 1}\n{"a": 2}\n{"a": ', encoding="utf-8")
    assert server._jsonl(log) == [{"a": 1}, {"a": 2}]
    assert server._jsonl(log, last=2) == [{"a": 2}]
