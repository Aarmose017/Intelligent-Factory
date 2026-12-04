"""Tests for the Modbus TCP codec, hardened VirtualPLC, and closed-loop live bridge (--modbus)."""
import socket
import struct

from fastapi.testclient import TestClient
import pytest

from engine import log
from engine.policy import load_settings
from engine.respond import Responder
from engine.store import StateStore
from ot.modbus import (
    EXC_ILLEGAL_DATA_ADDRESS,
    EXC_ILLEGAL_DATA_VALUE,
    EXC_ILLEGAL_FUNCTION,
    EXC_SERVER_DEVICE_BUSY,
    FC_WRITE_SINGLE_COIL,
    ModbusExceptionResponse,
    ModbusTCPClient,
    pack_coils,
    pack_mbap,
    unpack_coils,
)
from ot.plc import (
    COIL_ISOLATE_M1,
    COIL_ISOLATE_M2,
    COIL_RESTORE_BASELINE,
    COIL_RESUME_LINE,
    COIL_SAFE_STATE,
    NUM_COILS,
    NUM_REGISTERS,
    REG_AT_BASELINE,
    REG_LINE_DRAINED,
    REG_M1_DELAY_MS,
    REG_M1_ISOLATED,
    REG_SAFE_STOPPED,
    REG_SINK_RECEIVED,
    REG_TOPOLOGY,
    ModbusLineControl,
    VirtualPLC,
)
import receiver.main as rx
from sim.line import build, quiet
from sim.live import run_live


def test_coil_bit_packing_lsb_first_across_byte_boundary():
    bits = [True, False, True, False, False, False, False, True, True, False]
    packed = pack_coils(bits)
    assert packed == bytes([0b10000101, 0b00000001])
    assert unpack_coils(packed, len(bits)) == bits


def test_modbus_plc_reads_telemetry_and_enforces_standard_exceptions():
    env, nodes = build(seed=0, topology="single")
    with VirtualPLC(env, nodes, host="127.0.0.1", port=0) as plc:
        env.process(plc.scan_loop())
        with quiet():
            env.run(until=10)

        with ModbusTCPClient(plc.host, plc.port) as client:
            regs = client.read_holding_registers(0, NUM_REGISTERS)
            assert regs[REG_TOPOLOGY] == 1
            assert regs[REG_M1_DELAY_MS] == 1100
            assert regs[REG_SINK_RECEIVED] > 0
            assert regs[REG_AT_BASELINE] == 1
            assert regs[REG_LINE_DRAINED] == 0

            # Telemetry holding registers are strictly read-only (FC 06 -> 0x02).
            with pytest.raises(ModbusExceptionResponse) as exc:
                client.write_single_register(REG_M1_DELAY_MS, 5000)
            assert exc.value.exception_code == EXC_ILLEGAL_DATA_ADDRESS

            # Out-of-bounds register read -> 0x02.
            with pytest.raises(ModbusExceptionResponse) as exc:
                client.read_holding_registers(0, NUM_REGISTERS + 1)
            assert exc.value.exception_code == EXC_ILLEGAL_DATA_ADDRESS

            # Out-of-bounds coil read -> 0x02.
            with pytest.raises(ModbusExceptionResponse) as exc:
                client.read_coils(0, NUM_COILS + 1)
            assert exc.value.exception_code == EXC_ILLEGAL_DATA_ADDRESS

            # MACHINE2 coil does not exist on single topology -> 0x02.
            with pytest.raises(ModbusExceptionResponse) as exc:
                client.write_single_coil(COIL_ISOLATE_M2, True)
            assert exc.value.exception_code == EXC_ILLEGAL_DATA_ADDRESS

            # Unknown function code (0x10 Write Multiple Registers) -> 0x01 Illegal Function.
            with pytest.raises(ModbusExceptionResponse) as exc:
                client._transact(bytes([0x10, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x01]))
            assert exc.value.exception_code == EXC_ILLEGAL_FUNCTION

            # Invalid raw coil value (must be 0xFF00 or 0x0000) -> 0x03 Illegal Data Value.
            with pytest.raises(ModbusExceptionResponse) as exc:
                client._transact(struct.pack(">BHH", FC_WRITE_SINGLE_COIL, COIL_ISOLATE_M1, 0x1234))
            assert exc.value.exception_code == EXC_ILLEGAL_DATA_VALUE


def test_modbus_server_survives_malformed_and_oversized_frames():
    env, nodes = build(seed=0, topology="single")
    with VirtualPLC(env, nodes, host="127.0.0.1", port=0) as plc:
        # 1. Wrong protocol_id (non-zero)
        with socket.create_connection((plc.host, plc.port), timeout=2) as s:
            s.sendall(struct.pack(">HHHB", 1, 0x1337, 6, 1) + b"\x03\x00\x00\x00\x01")
            assert s.recv(64) == b""

        # 2. Oversized length exceeding 260-byte Modbus TCP ADU cap
        with socket.create_connection((plc.host, plc.port), timeout=2) as s:
            s.sendall(struct.pack(">HHHB", 2, 0, 5000, 1))
            assert s.recv(64) == b""

        # 3. Truncated PDU
        with socket.create_connection((plc.host, plc.port), timeout=2) as s:
            s.sendall(pack_mbap(3, 1, b"\x03\x00\x00\x00\x01")[:-2])
            s.shutdown(socket.SHUT_WR)
            assert s.recv(64) == b""

        # Server remains healthy and serves valid requests immediately after hostile frames.
        with ModbusTCPClient(plc.host, plc.port) as client:
            regs = client.read_holding_registers(REG_TOPOLOGY, 1)
            assert regs == [1]

        assert plc.stats()["malformed_frames"] >= 2


def test_modbus_virtual_plc_isolate_safe_state_and_resume_on_parallel_line():
    env, nodes = build(seed=0, topology="parallel")
    with VirtualPLC(env, nodes, host="127.0.0.1", port=0) as plc:
        env.process(plc.scan_loop())
        ctrl = ModbusLineControl(env, host=plc.host, port=plc.port, machines=("MACHINE1", "MACHINE2"))
        try:
            with quiet():
                env.run(until=10)

            # Tier 2 isolate MACHINE1 over Modbus FC 05 -> MACHINE1 stops, MACHINE2 keeps producing.
            def _do_iso():
                yield ctrl.isolate("MACHINE1")

            env.process(_do_iso())
            with quiet():
                env.run(until=15)
            m1_at_15 = nodes["MACHINE1"].stats["num_item_processed"]
            m2_at_15 = nodes["MACHINE2"].stats["num_item_processed"]
            assert ctrl.read_telemetry()["m1_isolated"] is True
            assert ctrl.held == {"MACHINE1": True}

            with quiet():
                env.run(until=25)
            assert nodes["MACHINE1"].stats["num_item_processed"] == m1_at_15
            assert nodes["MACHINE2"].stats["num_item_processed"] > m2_at_15

            # Tier 3 safe state over Modbus FC 05 -> drains line completely.
            ctrl.safe_state()
            with quiet():
                env.run(until=40)
            telem = ctrl.read_telemetry()
            assert telem["safe_stopped"] is True
            assert telem["drained"] is True
            assert ctrl.drained() is True

            # Resume over Modbus FC 05 -> line produces items again.
            before_resume = nodes["SINK"].stats["num_item_received"]
            ctrl.resume()
            with quiet():
                env.run(until=55)
            assert ctrl.stopped_at is None
            assert nodes["SINK"].stats["num_item_received"] > before_resume
            assert ctrl.stats()["fc05"] >= 3
            assert ctrl.stats()["fc03"] >= 4
        finally:
            ctrl.close()


@pytest.fixture
def live_rx(tmp_path, monkeypatch):
    log_path = tmp_path / "response.jsonl"
    store = StateStore(":memory:")
    monkeypatch.setattr(log, "LOG", log_path)
    monkeypatch.setattr(rx, "STORE", store)
    monkeypatch.setattr(
        rx, "RESPONDER",
        Responder(rx.RULES, load_settings(), policy_sha256=rx.POLICY_SHA256,
                  store=store, composite_rules=rx.COMPOSITE_RULES),
    )
    monkeypatch.setattr(rx, "SEEN", {})
    monkeypatch.setattr(rx, "KEY", "test-alert-key")
    monkeypatch.setattr(rx, "OPERATOR_KEY", "test-operator-key")
    monkeypatch.setattr(rx, "VIEWER_KEY", "test-viewer-key")
    yield TestClient(rx.app)
    store.close()


def test_live_bridge_drift_closed_loop_over_modbus_tcp(live_rx):
    def send_fn(alert):
        r = live_rx.post("/alert", json=alert, headers={"X-Alert-Key": "test-alert-key"})
        assert r.status_code == 200
        return r.json(), 1.0

    res = run_live(attack="drift", topology="parallel", until=100, seed=0, factor=0,
                   send_fn=send_fn, use_modbus=True)
    assert res["alerts_sent"] > 0
    assert any("CONTAINED: MACHINE1 isolated" in line for line in res["timeline"])
    assert any("RECOVERED" in line for line in res["timeline"])
    assert res["modbus"]["client"]["fc05"] >= 3  # isolate + restore_baseline + resume
    assert res["modbus"]["client"]["fc03"] >= 3
    assert res["modbus"]["plc"]["malformed_frames"] == 0
    assert res["good"] > 120


def test_live_bridge_skip_step_live_approval_over_modbus_tcp(live_rx):
    approved = {"done": False}

    def send_fn(alert):
        r = live_rx.post("/alert", json=alert, headers={"X-Alert-Key": "test-alert-key"})
        assert r.status_code == 200
        return r.json(), 1.0

    def poll_fn(inc_id):
        if not approved["done"]:
            # Prove detector key cannot self-approve, then operator key approves cleanly.
            bad = live_rx.post(f"/approvals/{inc_id}", json={"decision": "approve", "operator": "rogue"},
                               headers={"X-Operator-Key": "test-alert-key"})
            assert bad.status_code == 401
            ok = live_rx.post(f"/approvals/{inc_id}", json={"decision": "approve", "operator": "aykhan"},
                              headers={"X-Operator-Key": "test-operator-key"})
            assert ok.status_code == 200
            approved["done"] = True
        r = live_rx.get(f"/approvals/{inc_id}", headers={"X-Alert-Key": "test-alert-key"})
        assert r.status_code == 200
        return r.json()

    res = run_live(attack="skip_step", topology="parallel", until=100, seed=0, factor=0,
                   send_fn=send_fn, live_approval=True, poll_fn=poll_fn, use_modbus=True)
    assert approved["done"] is True
    assert any("OPERATOR APPROVED by aykhan" in line for line in res["timeline"])
    assert any("CONTAINED: line drained to safe state" in line for line in res["timeline"])
    assert any("RECOVERED" in line for line in res["timeline"])
    assert res["modbus"]["client"]["fc05"] >= 3  # safe_state + restore_baseline + resume
    assert res["modbus"]["plc"]["exceptions"] == 0


@pytest.mark.parametrize("attack,expected_tier", [
    ("drift", 2),
    ("brute_force_io", 2),
    ("device_shutdown", 2),
    ("spoof_report", 1),
    ("skip_step", 3),
])
def test_all_five_attacks_end_to_end_strictly_over_modbus_tcp(live_rx, attack, expected_tier):
    def send_fn(alert):
        r = live_rx.post("/alert", json=alert, headers={"X-Alert-Key": "test-alert-key"})
        assert r.status_code == 200
        return r.json(), 1.0

    res = run_live(attack=attack, topology="parallel", until=100, seed=0, factor=0,
                   send_fn=send_fn, use_modbus=True)
    assert res["alerts_sent"] > 0
    assert expected_tier in res["acted_tier"].values()
    assert res["modbus"]["client"]["fc03"] >= 90  # telemetry polled every tick over Modbus FC 03
    if expected_tier >= 2:
        assert res["modbus"]["client"]["fc05"] >= 3
        assert any("RECOVERED" in line for line in res["timeline"])
    else:
        assert res["modbus"]["client"]["fc05"] == 0  # Tier 1 spoof never actuates coils


def test_virtual_plc_hardening_nonfinite_queue_flood_slowloris_and_per_machine_release():
    import time
    from ot.modbus import ModbusTCPServer

    # 1. Non-finite processing_delay (inf / nan) never crashes _u16() snapshot refresh.
    env, nodes = build(seed=0, topology="parallel")
    nodes["MACHINE1"].processing_delay = float("inf")
    nodes["MACHINE2"].processing_delay = float("nan")
    with VirtualPLC(env, nodes, host="127.0.0.1", port=0) as plc:
        plc.scan_once()
        with ModbusTCPClient(plc.host, plc.port) as c:
            regs = c.read_holding_registers(0, NUM_REGISTERS)
            assert regs[REG_M1_DELAY_MS] == 0xFFFF

    # 2. Bounded FC 05 command queue rejects floods with 0x06 Server Device Busy.
    env, nodes = build(seed=0, topology="parallel")
    with VirtualPLC(env, nodes, host="127.0.0.1", port=0) as plc:
        with ModbusTCPClient(plc.host, plc.port) as c:
            busy = 0
            for i in range(100):
                try:
                    c.write_single_coil(COIL_ISOLATE_M1, bool(i % 2))
                except ModbusExceptionResponse as e:
                    assert e.exception_code == EXC_SERVER_DEVICE_BUSY
                    busy += 1
            assert busy >= 30 and plc._cmd_queue.qsize() == 64

    # 3. Clearing COIL_ISOLATE_M1 releases ONLY MACHINE1, keeping MACHINE2 isolated.
    env, nodes = build(seed=0, topology="parallel")
    with VirtualPLC(env, nodes, host="127.0.0.1", port=0) as plc:
        env.process(plc.scan_loop())
        with ModbusTCPClient(plc.host, plc.port) as c:
            c.write_single_coil(COIL_ISOLATE_M1, True)
            c.write_single_coil(COIL_ISOLATE_M2, True)
            with quiet():
                env.run(until=5)
            assert set(plc.control.held.keys()) == {"MACHINE1", "MACHINE2"}
            c.write_single_coil(COIL_ISOLATE_M1, False)
            with quiet():
                env.run(until=7)
            assert set(plc.control.held.keys()) == {"MACHINE2"}

    # 4. Per-frame deadline evicts Slowloris partial-header sockets even when all slots are filled.
    env, nodes = build(seed=0, topology="single")
    plc = VirtualPLC(env, nodes, host="127.0.0.1", port=0)
    plc.server.stop()
    plc.server = ModbusTCPServer(plc, host="127.0.0.1", port=0, max_connections=4, socket_timeout=2.0, frame_timeout=0.2)
    with plc:
        socks = []
        for _ in range(4):
            s = socket.create_connection((plc.host, plc.port), timeout=1)
            s.sendall(b"\x00")  # 1-byte Slowloris header stall
            socks.append(s)
        time.sleep(0.35)  # frame_timeout=0.2s must evict all 4 stalled sockets
        with ModbusTCPClient(plc.host, plc.port, timeout=1.0) as c:
            assert c.read_holding_registers(REG_TOPOLOGY, 1) == [1]
        for s in socks:
            s.close()


def test_modbus_pipelining_fragmentation_and_safe_state_off_guard():
    import time
    from ot.modbus import FC_READ_HOLDING_REGISTERS

    env, nodes = build(seed=0, topology="parallel")
    with VirtualPLC(env, nodes, host="127.0.0.1", port=0) as plc:
        env.process(plc.scan_loop())

        # 1. 10 pipelined FC 03 frames in a single TCP segment.
        with socket.create_connection((plc.host, plc.port), timeout=2) as s:
            s.settimeout(2.0)
            pdu = struct.pack(">BHH", FC_READ_HOLDING_REGISTERS, 0, 2)
            s.sendall(b"".join(pack_mbap(tx, 1, pdu) for tx in range(1, 11)))
            got_tx = []
            for _ in range(10):
                hdr = b""
                while len(hdr) < 7:
                    hdr += s.recv(7 - len(hdr))
                tx, _proto, length, _unit = struct.unpack(">HHHB", hdr)
                body = b""
                while len(body) < length - 1:
                    body += s.recv(length - 1 - len(body))
                got_tx.append(tx)
            assert got_tx == list(range(1, 11))

        # 2. 1-byte fragmented valid frame within 0.5 s deadline still succeeds.
        with socket.create_connection((plc.host, plc.port), timeout=2) as s:
            s.settimeout(2.0)
            frame = pack_mbap(42, 1, struct.pack(">BHH", FC_READ_HOLDING_REGISTERS, REG_TOPOLOGY, 1))
            for b in frame:
                s.sendall(bytes([b]))
                time.sleep(0.01)
            hdr = s.recv(7)
            tx, _, length, _ = struct.unpack(">HHHB", hdr)
            body = s.recv(length - 1)
            assert tx == 42 and struct.unpack(">H", body[2:4])[0] == 2

        # 3. Writing COIL_SAFE_STATE=OFF does not bypass explicit COIL_RESUME_LINE.
        with ModbusTCPClient(plc.host, plc.port) as c:
            c.write_single_coil(COIL_SAFE_STATE, True)
            with quiet():
                env.run(until=5)
            assert plc.control.stopped_at is not None
            c.write_single_coil(COIL_SAFE_STATE, False)
            with quiet():
                env.run(until=8)
            assert plc.control.stopped_at is not None


def test_modbus_idle_reconnect_and_all_256_function_codes():
    import time
    from ot.modbus import FC_READ_COILS, FC_READ_HOLDING_REGISTERS, FC_WRITE_SINGLE_COIL, FC_WRITE_SINGLE_REGISTER, ModbusTCPServer

    env, nodes = build(seed=0, topology="single")
    plc = VirtualPLC(env, nodes, host="127.0.0.1", port=0)
    plc.server.stop()
    plc.server = ModbusTCPServer(plc, host="127.0.0.1", port=0, socket_timeout=0.2, frame_timeout=0.2)
    with plc:
        with ModbusTCPClient(plc.host, plc.port, timeout=1.0) as c:
            assert c.read_holding_registers(REG_TOPOLOGY, 1) == [1]
            time.sleep(0.35)  # server closes idle socket; client must reconnect cleanly once
            assert c.read_holding_registers(REG_TOPOLOGY, 1) == [1]

            # Generation-based fuzzing across all 256 possible Modbus function codes (0x00..0xFF).
            supported = {FC_READ_COILS, FC_READ_HOLDING_REGISTERS, FC_WRITE_SINGLE_COIL, FC_WRITE_SINGLE_REGISTER}
            for fc in range(256):
                if fc in supported:
                    continue
                with pytest.raises(ModbusExceptionResponse) as exc:
                    c._transact(bytes([fc, 0x00, 0x00, 0x00, 0x01]))
                assert exc.value.exception_code == EXC_ILLEGAL_FUNCTION


def test_modbus_evicts_silent_squatters_under_slot_exhaustion_dos():
    import socket
    import time

    env, nodes = build(seed=0, topology="single")
    plc = VirtualPLC(env, nodes, host="127.0.0.1", port=0)
    squatters = []
    with plc:
        try:
            for _ in range(32):
                squatters.append(socket.create_connection((plc.host, plc.port), timeout=1.0))
            time.sleep(0.08)
            with ModbusTCPClient(plc.host, plc.port, timeout=1.5) as legit:
                assert legit.read_holding_registers(REG_TOPOLOGY, 1) == [1]
                legit.write_single_coil(COIL_ISOLATE_M1, True)
            assert plc.stats()["evicted_idle"] >= 1
        finally:
            for s in squatters:
                try:
                    s.close()
                except OSError:
                    pass




