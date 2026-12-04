"""FactorySimPy Virtual PLC exposing process telemetry and reversible actuators over Modbus TCP.

Register map (Holding Registers, FC 03 — strictly read-only; FC 06 rejected with 0x02):
  0:  SIM_TIME_DS        simulation time in deciseconds (env.now * 10)
  1:  TOPOLOGY           1 = single, 2 = parallel
  2:  SINK_RECEIVED      Sink num_item_received
  3:  TOTAL_PROCESSED    sum of machine num_item_processed
  4:  LINE_DRAINED       1 if LineControl.drained() else 0
  5:  AT_BASELINE        1 if LineControl.at_baseline() else 0
  6:  M1_STATE           0=IDLE, 1=SETUP, 2=PROCESSING, 3=BLOCKED
  7:  M1_DELAY_MS        MACHINE1 processing_delay * 1000 (ms)
  8:  M1_PROCESSED       MACHINE1 num_item_processed
  9:  M1_OUT_HAS_ROOM    1 if MACHINE1 output buffer has free capacity else 0
  10: M2_STATE           MACHINE2 state code (0 on single line)
  11: M2_DELAY_MS        MACHINE2 processing_delay * 1000 (0 on single line)
  12: M2_PROCESSED       MACHINE2 num_item_processed (0 on single line)
  13: M2_OUT_HAS_ROOM    1 if MACHINE2 output buffer has free capacity else 0
  14: M1_ISOLATED        1 if MACHINE1 worker slots are held by LineControl else 0
  15: M2_ISOLATED        1 if MACHINE2 worker slots are held by LineControl else 0
  16: SAFE_STOPPED       1 if LineControl is in Tier 3 safe state else 0
  17: LAST_DEVIATION_DS  last_deviation_at * 10 (0xFFFF if no deviation recorded)
  18: M1_IN_READY        len(MACHINE1 input buffer ready_items)
  19: M2_IN_READY        len(MACHINE2 input buffer ready_items) (0 on single line)

Coil map (FC 01 Read Coils / FC 05 Write Single Coil):
  0:  ISOLATE_M1         ON -> Tier 2 isolate MACHINE1; OFF -> release if isolated
  1:  ISOLATE_M2         ON -> Tier 2 isolate MACHINE2 (parallel only; 0x02 on single)
  2:  SAFE_STATE         ON -> Tier 3 stop Source & drain line to idle
  3:  RESTORE_BASELINE   ON -> pulse to call LineControl.restore_baseline() (auto-clears)
  4:  RESUME_LINE        ON -> pulse to call LineControl.resume() (auto-clears)
"""
import math
import queue
import threading

from factorysimpy.edges.buffer import Buffer

from actions.line import LineControl
from ot.modbus import (
    EXC_ILLEGAL_DATA_ADDRESS,
    EXC_SERVER_DEVICE_BUSY,
    FC_READ_COILS,
    FC_READ_HOLDING_REGISTERS,
    FC_WRITE_SINGLE_COIL,
    FC_WRITE_SINGLE_REGISTER,
    ModbusExceptionResponse,
    ModbusTCPClient,
    ModbusTCPServer,
)

REG_SIM_TIME_DS = 0
REG_TOPOLOGY = 1
REG_SINK_RECEIVED = 2
REG_TOTAL_PROCESSED = 3
REG_LINE_DRAINED = 4
REG_AT_BASELINE = 5
REG_M1_STATE = 6
REG_M1_DELAY_MS = 7
REG_M1_PROCESSED = 8
REG_M1_OUT_HAS_ROOM = 9
REG_M2_STATE = 10
REG_M2_DELAY_MS = 11
REG_M2_PROCESSED = 12
REG_M2_OUT_HAS_ROOM = 13
REG_M1_ISOLATED = 14
REG_M2_ISOLATED = 15
REG_SAFE_STOPPED = 16
REG_LAST_DEVIATION_DS = 17
REG_M1_IN_READY = 18
REG_M2_IN_READY = 19
NUM_REGISTERS = 20

COIL_ISOLATE_M1 = 0
COIL_ISOLATE_M2 = 1
COIL_SAFE_STATE = 2
COIL_RESTORE_BASELINE = 3
COIL_RESUME_LINE = 4
NUM_COILS = 5

STATE_CODES = {
    "IDLE_STATE": 0,
    "SETUP_STATE": 1,
    "PROCESSING_STATE": 2,
    "BLOCKED_STATE": 3,
}
CODE_TO_STATE = {v: k for k, v in STATE_CODES.items()}

SUBSYSTEM_COIL = {"MACHINE1": COIL_ISOLATE_M1, "MACHINE2": COIL_ISOLATE_M2}
SUBSYSTEM_ISO_REG = {"MACHINE1": REG_M1_ISOLATED, "MACHINE2": REG_M2_ISOLATED}


def _u16(value):
    if not isinstance(value, (int, float)) or math.isnan(value):
        return 0
    if math.isinf(value):
        return 0xFFFF if value > 0 else 0
    return max(0, min(0xFFFF, int(round(value))))


def _out_has_room(buffers):
    return 1 if any(
        len(b.inbuiltstore.ready_items) + len(b.inbuiltstore.reserved_items) < b.inbuiltstore.capacity
        for b in buffers
    ) else 0


class VirtualPLC:
    """Thread-safe Modbus TCP PLC bound to a live FactorySimPy environment and LineControl.

    Socket threads only read snapshots and enqueue actuator coils; the SimPy scan_loop() executes
    every LineControl mutation safely on the simulation thread.
    """

    def __init__(self, env, nodes, control=None, host="127.0.0.1", port=0, scan_period=0.1):
        self.env = env
        self.nodes = nodes
        self.control = control if control is not None else LineControl(env, nodes)
        self.scan_period = scan_period
        self.has_m2 = "MACHINE2" in self.control.machines
        self._in_bufs = {
            mid: [n for n in nodes.values() if isinstance(n, Buffer) and n.dest_node is m]
            for mid, m in self.control.machines.items()
        }
        self._out_bufs = {
            mid: [n for n in nodes.values() if isinstance(n, Buffer) and n.src_node is m]
            for mid, m in self.control.machines.items()
        }
        self._lock = threading.Lock()
        self._regs = [0] * NUM_REGISTERS
        self._coils = [False] * NUM_COILS
        self._cmd_queue = queue.Queue(maxsize=64)
        self._iso_events = {}
        self._iso_done = {"MACHINE1": False, "MACHINE2": False}
        self._refresh_snapshot()
        self.server = ModbusTCPServer(self, host=host, port=port)

    @property
    def host(self):
        return self.server.host

    @property
    def port(self):
        return self.server.port

    def start(self):
        self.server.start()
        return self

    def stop(self):
        self.server.stop()

    def stats(self):
        return self.server.stats()

    def __enter__(self):
        return self.start()

    def __exit__(self, *_):
        self.stop()

    # ---- Modbus handler interface (called on server socket threads) ----

    def read_coils(self, start, count):
        if start + count > NUM_COILS:
            raise ModbusExceptionResponse(FC_READ_COILS, EXC_ILLEGAL_DATA_ADDRESS)
        with self._lock:
            return list(self._coils[start : start + count])

    def read_holding_registers(self, start, count):
        if start + count > NUM_REGISTERS:
            raise ModbusExceptionResponse(FC_READ_HOLDING_REGISTERS, EXC_ILLEGAL_DATA_ADDRESS)
        with self._lock:
            return list(self._regs[start : start + count])

    def write_single_coil(self, addr, value):
        if addr >= NUM_COILS or (addr == COIL_ISOLATE_M2 and not self.has_m2):
            raise ModbusExceptionResponse(FC_WRITE_SINGLE_COIL, EXC_ILLEGAL_DATA_ADDRESS)
        try:
            self._cmd_queue.put_nowait((addr, bool(value)))
        except queue.Full:
            raise ModbusExceptionResponse(FC_WRITE_SINGLE_COIL, EXC_SERVER_DEVICE_BUSY)
        with self._lock:
            self._coils[addr] = bool(value)

    def write_single_register(self, addr, value):
        # Telemetry holding registers are read-only; refuse register writes cleanly per spec.
        raise ModbusExceptionResponse(FC_WRITE_SINGLE_REGISTER, EXC_ILLEGAL_DATA_ADDRESS)

    # ---- SimPy scan cycle (runs on the simulation thread) ----

    def _watch_isolate(self, machine_id, ev):
        yield ev
        self._iso_done[machine_id] = machine_id in self.control.held
        self._refresh_snapshot()

    def _apply_command(self, addr, value):
        if addr == COIL_ISOLATE_M1:
            if value:
                if "MACHINE1" not in self.control.held:
                    ev = self.control.isolate("MACHINE1")
                    self._iso_done["MACHINE1"] = False
                    self._iso_events["MACHINE1"] = ev
                    self.env.process(self._watch_isolate("MACHINE1", ev))
            elif "MACHINE1" in self.control.held:
                self.control.release_machine("MACHINE1")
                self._iso_done["MACHINE1"] = False
        elif addr == COIL_ISOLATE_M2 and self.has_m2:
            if value:
                if "MACHINE2" not in self.control.held:
                    ev = self.control.isolate("MACHINE2")
                    self._iso_done["MACHINE2"] = False
                    self._iso_events["MACHINE2"] = ev
                    self.env.process(self._watch_isolate("MACHINE2", ev))
            elif "MACHINE2" in self.control.held:
                self.control.release_machine("MACHINE2")
                self._iso_done["MACHINE2"] = False
        elif addr == COIL_SAFE_STATE and value:
            self.control.safe_state()
            self._iso_done["MACHINE1"] = False
            self._iso_done["MACHINE2"] = False
        elif addr == COIL_RESTORE_BASELINE and value:
            self.control.restore_baseline()
        elif addr == COIL_RESUME_LINE and value:
            self.control.resume()
            self._iso_done["MACHINE1"] = False
            self._iso_done["MACHINE2"] = False

    def _refresh_snapshot(self):
        m1 = self.control.machines["MACHINE1"]
        m2 = self.control.machines.get("MACHINE2")
        sink = self.nodes["SINK"]
        total_proc = sum(m.stats["num_item_processed"] for m in self.control.machines.values())
        m1_delay = m1.processing_delay if isinstance(m1.processing_delay, (int, float)) else 0.0
        m2_delay = (m2.processing_delay if isinstance(m2.processing_delay, (int, float)) else 0.0) if m2 else 0.0
        last_dev = 0xFFFF if self.control.last_deviation_at < 0 else _u16(self.control.last_deviation_at * 10.0)

        regs = [
            _u16(self.env.now * 10.0),
            2 if self.has_m2 else 1,
            _u16(sink.stats["num_item_received"]),
            _u16(total_proc),
            1 if self.control.drained() else 0,
            1 if self.control.at_baseline() else 0,
            STATE_CODES.get(m1.state, 0),
            _u16(m1_delay * 1000.0),
            _u16(m1.stats["num_item_processed"]),
            _out_has_room(self._out_bufs["MACHINE1"]),
            STATE_CODES.get(m2.state, 0) if m2 else 0,
            _u16(m2_delay * 1000.0) if m2 else 0,
            _u16(m2.stats["num_item_processed"]) if m2 else 0,
            _out_has_room(self._out_bufs["MACHINE2"]) if m2 else 0,
            1 if self._iso_done["MACHINE1"] and "MACHINE1" in self.control.held else 0,
            1 if self._iso_done["MACHINE2"] and "MACHINE2" in self.control.held else 0,
            1 if self.control.stopped_at is not None else 0,
            last_dev,
            _u16(sum(len(b.inbuiltstore.ready_items) for b in self._in_bufs["MACHINE1"])),
            _u16(sum(len(b.inbuiltstore.ready_items) for b in self._in_bufs["MACHINE2"])) if m2 else 0,
        ]
        coils = [
            "MACHINE1" in self.control.held,
            "MACHINE2" in self.control.held,
            self.control.stopped_at is not None,
            False,
            False,
        ]
        with self._lock:
            self._regs = regs
            self._coils = coils

    def scan_once(self):
        while True:
            try:
                addr, value = self._cmd_queue.get_nowait()
            except queue.Empty:
                break
            self._apply_command(addr, value)
        self._refresh_snapshot()

    def scan_loop(self):
        """SimPy process emulating a deterministic PLC scan cycle."""
        while True:
            self.scan_once()
            yield self.env.timeout(self.scan_period)


class ModbusLineControl:
    """LineControl-compatible actuator client that drives VirtualPLC strictly over Modbus TCP."""

    def __init__(self, env, host="127.0.0.1", port=5020, unit_id=1, machines=("MACHINE1",), poll_period=0.1):
        self.env = env
        self.machines = {m: m for m in machines}
        self.poll_period = poll_period
        self.client = ModbusTCPClient(host=host, port=port, unit_id=unit_id)
        self.client.connect()

    def close(self):
        self.client.close()

    def read_telemetry(self):
        regs = self.client.read_holding_registers(0, NUM_REGISTERS)
        return {
            "sim_time_s": regs[REG_SIM_TIME_DS] / 10.0,
            "topology": "parallel" if regs[REG_TOPOLOGY] == 2 else "single",
            "sink_received": regs[REG_SINK_RECEIVED],
            "total_processed": regs[REG_TOTAL_PROCESSED],
            "drained": bool(regs[REG_LINE_DRAINED]),
            "at_baseline": bool(regs[REG_AT_BASELINE]),
            "m1_state": CODE_TO_STATE.get(regs[REG_M1_STATE], "IDLE_STATE"),
            "m1_delay_s": regs[REG_M1_DELAY_MS] / 1000.0,
            "m1_processed": regs[REG_M1_PROCESSED],
            "m1_isolated": bool(regs[REG_M1_ISOLATED]),
            "m2_isolated": bool(regs[REG_M2_ISOLATED]),
            "safe_stopped": bool(regs[REG_SAFE_STOPPED]),
            "last_deviation_at": -1.0 if regs[REG_LAST_DEVIATION_DS] == 0xFFFF else regs[REG_LAST_DEVIATION_DS] / 10.0,
        }

    @property
    def held(self):
        coils = self.client.read_coils(COIL_ISOLATE_M1, 2)
        out = {}
        if coils[0]:
            out["MACHINE1"] = True
        if coils[1]:
            out["MACHINE2"] = True
        return out

    @property
    def stopped_at(self):
        val = self.client.read_holding_registers(REG_SAFE_STOPPED, 1)[0]
        return 0.0 if val else None

    @property
    def last_deviation_at(self):
        val = self.client.read_holding_registers(REG_LAST_DEVIATION_DS, 1)[0]
        return -1.0 if val == 0xFFFF else val / 10.0

    def isolate(self, machine_id):
        coil = SUBSYSTEM_COIL.get(machine_id)
        iso_reg = SUBSYSTEM_ISO_REG.get(machine_id)
        if coil is None:
            return self.env.timeout(0)
        self.client.write_single_coil(coil, True)

        def _wait():
            while True:
                yield self.env.timeout(self.poll_period)
                regs = self.client.read_holding_registers(iso_reg, 1)
                stopped = self.client.read_holding_registers(REG_SAFE_STOPPED, 1)
                if regs[0] or stopped[0]:
                    return

        return self.env.process(_wait())

    def safe_state(self):
        self.client.write_single_coil(COIL_SAFE_STATE, True)

    def drained(self):
        return bool(self.client.read_holding_registers(REG_LINE_DRAINED, 1)[0])

    def restore_baseline(self):
        self.client.write_single_coil(COIL_RESTORE_BASELINE, True)

    def at_baseline(self):
        return bool(self.client.read_holding_registers(REG_AT_BASELINE, 1)[0])

    def resume(self):
        self.client.write_single_coil(COIL_RESUME_LINE, True)

    def stats(self):
        return self.client.stats()


def modbus_detector(env, modbus_ctrl, emit, period=1.0, band=(0.9, 1.3)):
    """Poll telemetry strictly over Modbus TCP (FC 03 holding registers + FC 01 coils) and emit alerts.

    Reads zero FactorySimPy Python objects directly, demonstrating full OT protocol decoupling
    across all 5 core ATT&CK for ICS scenarios (T0836, T0806, T0889, T0816, T1692.002).
    """
    from sim.detector import alert as make_alert

    n = 0
    skipped_before = 0
    machines = tuple(modbus_ctrl.machines.keys())
    delay_hist = {mid: [] for mid in machines}
    prev_proc = {mid: 0 for mid in machines}
    stall_ticks = {mid: 0 for mid in machines}
    spoof_hist = {mid: [] for mid in machines}
    stall_limit = 5

    while True:
        yield env.timeout(period)
        regs = modbus_ctrl.client.read_holding_registers(0, NUM_REGISTERS)
        coils = modbus_ctrl.client.read_coils(COIL_ISOLATE_M1, 2)
        held = set()
        if coils[0]:
            held.add("MACHINE1")
        if coils[1]:
            held.add("MACHINE2")

        m_specs = [
            ("MACHINE1", REG_M1_STATE, REG_M1_DELAY_MS, REG_M1_PROCESSED, REG_M1_IN_READY, REG_M1_OUT_HAS_ROOM),
        ]
        if regs[REG_TOPOLOGY] == 2 and "MACHINE2" in modbus_ctrl.machines:
            m_specs.append(
                ("MACHINE2", REG_M2_STATE, REG_M2_DELAY_MS, REG_M2_PROCESSED, REG_M2_IN_READY, REG_M2_OUT_HAS_ROOM)
            )

        for mid, r_state, r_delay, r_proc, r_in, r_out in m_specs:
            delay = regs[r_delay] / 1000.0
            state_str = CODE_TO_STATE.get(regs[r_state], "IDLE_STATE")
            proc = regs[r_proc]
            in_ready = regs[r_in]
            out_has_room = bool(regs[r_out])

            delay_hist[mid].append(delay)
            if len(delay_hist[mid]) > 6:
                delay_hist[mid].pop(0)
            low_hi = any(d < band[0] for d in delay_hist[mid]) and any(d > band[1] for d in delay_hist[mid])

            if delay < band[0] or (delay > band[1] and low_hi):
                n += 1
                conf = 0.9 if low_hi else 0.5
                emit(make_alert(n, env.now, "io_oscillation", conf, mid,
                                "modbus_processing_delay_s", list(band), delay))
            elif delay > band[1]:
                n += 1
                conf = min(0.95, 0.5 + (delay - band[1]) / 1.5)
                emit(make_alert(n, env.now, "sensor_drift", conf, mid,
                                "modbus_processing_delay_s", list(band), delay))

            if mid in held or regs[REG_SAFE_STOPPED]:
                stall_ticks[mid] = 0
            elif proc == prev_proc[mid] and in_ready > 0:
                stall_ticks[mid] += 1
            else:
                stall_ticks[mid] = 0
            prev_proc[mid] = proc
            if stall_ticks[mid] >= stall_limit:
                n += 1
                emit(make_alert(n, env.now, "unexpected_stoppage", 0.85, mid,
                                "modbus_machine_stall_ticks", [0, stall_limit - 1], stall_ticks[mid]))

            hist = spoof_hist[mid]
            hist.append(1 if (state_str == "BLOCKED_STATE" and out_has_room) else 0)
            if len(hist) > 4:
                hist.pop(0)
            if hist[-1] and sum(hist) >= 2:
                n += 1
                emit(make_alert(n, env.now, "telemetry_spoof", 0.85, mid,
                                "modbus_state_vs_output_buffer", ["PROCESSING_STATE", "IDLE_STATE"], state_str))

        skipped = regs[REG_SINK_RECEIVED] - regs[REG_TOTAL_PROCESSED]
        if skipped > skipped_before:
            n += 1
            emit(make_alert(n, env.now, "sequence_violation", 0.9, machines[0],
                            "modbus_items_skipping_machine", [0, 0], skipped - skipped_before))
        skipped_before = max(skipped, skipped_before)

