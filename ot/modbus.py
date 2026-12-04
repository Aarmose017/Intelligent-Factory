"""Minimal, spec-compliant Modbus TCP codec, server, and client (stdlib only).

Implements Modbus Application Protocol Specification v1.1b3 over TCP:
- 7-byte MBAP header (transaction_id, protocol_id=0, length, unit_id)
- FC 01 Read Coils, FC 03 Read Holding Registers, FC 05 Write Single Coil, FC 06 Write Single Register
- Standard Modbus exception responses (0x01 Illegal Function, 0x02 Illegal Data Address,
  0x03 Illegal Data Value, 0x04 Server Device Failure)
- Hardened framing: strict 260-byte ADU cap, protocol_id check, socket timeout, bounded concurrency.

Wire-compatible with standard Modbus TCP tools (pymodbus, Wireshark mbtcp, MITRE Caldera for OT).
"""
import socket
import socketserver
import struct
import threading
import time

MBAP_LEN = 7
MAX_ADU_LEN = 260  # 7-byte MBAP + max 253-byte PDU per Modbus TCP spec
MAX_PDU_LEN = 253

FC_READ_COILS = 0x01
FC_READ_HOLDING_REGISTERS = 0x03
FC_WRITE_SINGLE_COIL = 0x05
FC_WRITE_SINGLE_REGISTER = 0x06

EXC_ILLEGAL_FUNCTION = 0x01
EXC_ILLEGAL_DATA_ADDRESS = 0x02
EXC_ILLEGAL_DATA_VALUE = 0x03
EXC_SLAVE_DEVICE_FAILURE = 0x04
EXC_SERVER_DEVICE_BUSY = 0x06

COIL_ON = 0xFF00
COIL_OFF = 0x0000


class ModbusError(Exception):
    """Base error for Modbus TCP wire or protocol failures."""


class ModbusExceptionResponse(ModbusError):
    """Raised by client or handler to signal a standard Modbus exception code."""

    def __init__(self, function_code, exception_code, message=""):
        self.function_code = function_code & 0x7F
        self.exception_code = exception_code
        super().__init__(message or f"Modbus exception fc=0x{self.function_code:02x} code=0x{exception_code:02x}")


def pack_mbap(tx_id, unit_id, pdu):
    if not (1 <= len(pdu) <= MAX_PDU_LEN):
        raise ModbusError(f"PDU length out of range: {len(pdu)}")
    return struct.pack(">HHHB", tx_id & 0xFFFF, 0, len(pdu) + 1, unit_id & 0xFF) + pdu


def pack_coils(bits):
    """Pack boolean coil values LSB-first per Modbus spec."""
    nbytes = (len(bits) + 7) // 8
    out = bytearray(nbytes)
    for i, b in enumerate(bits):
        if b:
            out[i // 8] |= 1 << (i % 8)
    return bytes(out)


def unpack_coils(data, count):
    """Unpack LSB-first coil bytes into a list of booleans."""
    return [bool(data[i // 8] & (1 << (i % 8))) for i in range(count)]


def _recv_exact(sock, n, deadline=None):
    buf = bytearray()
    while len(buf) < n:
        if deadline is not None:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise socket.timeout("frame deadline exceeded")
            sock.settimeout(rem)
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None if not buf else b""
        buf.extend(chunk)
    return bytes(buf)


def dispatch_pdu(pdu, handler, counters=None):
    """Decode one Modbus PDU, invoke handler callbacks, and return response PDU bytes."""
    if not pdu:
        raise ModbusError("empty PDU")
    fc = pdu[0]
    try:
        if fc == FC_READ_COILS:
            if len(pdu) != 5:
                return struct.pack(">BB", fc | 0x80, EXC_ILLEGAL_DATA_VALUE)
            start, count = struct.unpack(">HH", pdu[1:5])
            if not (1 <= count <= 2000):
                return struct.pack(">BB", fc | 0x80, EXC_ILLEGAL_DATA_VALUE)
            bits = handler.read_coils(start, count)
            if len(bits) != count:
                return struct.pack(">BB", fc | 0x80, EXC_SLAVE_DEVICE_FAILURE)
            packed = pack_coils(bits)
            if counters is not None:
                counters["fc01_reads"] += 1
            return struct.pack(">BB", fc, len(packed)) + packed

        if fc == FC_READ_HOLDING_REGISTERS:
            if len(pdu) != 5:
                return struct.pack(">BB", fc | 0x80, EXC_ILLEGAL_DATA_VALUE)
            start, count = struct.unpack(">HH", pdu[1:5])
            if not (1 <= count <= 125):
                return struct.pack(">BB", fc | 0x80, EXC_ILLEGAL_DATA_VALUE)
            regs = handler.read_holding_registers(start, count)
            if len(regs) != count:
                return struct.pack(">BB", fc | 0x80, EXC_SLAVE_DEVICE_FAILURE)
            if counters is not None:
                counters["fc03_reads"] += 1
            return struct.pack(f">BB{count}H", fc, count * 2, *(int(v) & 0xFFFF for v in regs))

        if fc == FC_WRITE_SINGLE_COIL:
            if len(pdu) != 5:
                return struct.pack(">BB", fc | 0x80, EXC_ILLEGAL_DATA_VALUE)
            addr, raw_val = struct.unpack(">HH", pdu[1:5])
            if raw_val not in (COIL_ON, COIL_OFF):
                return struct.pack(">BB", fc | 0x80, EXC_ILLEGAL_DATA_VALUE)
            handler.write_single_coil(addr, raw_val == COIL_ON)
            if counters is not None:
                counters["fc05_writes"] += 1
            return pdu

        if fc == FC_WRITE_SINGLE_REGISTER:
            if len(pdu) != 5:
                return struct.pack(">BB", fc | 0x80, EXC_ILLEGAL_DATA_VALUE)
            addr, val = struct.unpack(">HH", pdu[1:5])
            handler.write_single_register(addr, val)
            if counters is not None:
                counters["fc06_writes"] += 1
            return pdu

        return struct.pack(">BB", fc | 0x80, EXC_ILLEGAL_FUNCTION)
    except ModbusExceptionResponse as exc:
        if counters is not None:
            counters["exceptions"] += 1
        return struct.pack(">BB", fc | 0x80, exc.exception_code)
    except Exception:
        if counters is not None:
            counters["exceptions"] += 1
        return struct.pack(">BB", fc | 0x80, EXC_SLAVE_DEVICE_FAILURE)


class _ModbusTCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        srv = self.server
        if not srv._conn_sem.acquire(blocking=False):
            return
        try:
            while not srv._stop_event.is_set():
                try:
                    # Wait up to idle_timeout for the first byte of the next request, then enforce a strict
                    # per-frame wall-clock deadline so byte-by-byte Slowloris cannot pin a worker slot.
                    self.request.settimeout(srv.socket_timeout)
                    first = self.request.recv(1)
                    if not first:
                        break
                    deadline = time.monotonic() + srv.frame_timeout
                    rest = _recv_exact(self.request, MBAP_LEN - 1, deadline=deadline)
                except (socket.timeout, OSError):
                    break
                if not rest or len(rest) != MBAP_LEN - 1:
                    with srv._stats_lock:
                        srv._stats["malformed_frames"] += 1
                    break
                header = first + rest
                tx_id, proto_id, length, unit_id = struct.unpack(">HHHB", header)
                pdu_len = length - 1
                if proto_id != 0 or not (1 <= pdu_len <= MAX_PDU_LEN):
                    with srv._stats_lock:
                        srv._stats["malformed_frames"] += 1
                    break
                try:
                    pdu = _recv_exact(self.request, pdu_len, deadline=deadline)
                except (socket.timeout, OSError):
                    with srv._stats_lock:
                        srv._stats["malformed_frames"] += 1
                    break
                if not pdu or len(pdu) != pdu_len:
                    with srv._stats_lock:
                        srv._stats["malformed_frames"] += 1
                    break
                with srv._stats_lock:
                    srv._stats["requests"] += 1
                    resp_pdu = dispatch_pdu(pdu, srv.modbus_handler, srv._stats)
                    if resp_pdu[0] & 0x80:
                        srv._stats["exception_responses"] += 1
                try:
                    self.request.settimeout(srv.frame_timeout)
                    self.request.sendall(pack_mbap(tx_id, unit_id, resp_pdu))
                except OSError:
                    break
        finally:
            srv._conn_sem.release()


class _ThreadingModbusServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, modbus_handler, max_connections=32, socket_timeout=5.0, frame_timeout=0.5):
        self.modbus_handler = modbus_handler
        self.socket_timeout = socket_timeout
        self.frame_timeout = frame_timeout
        self._conn_sem = threading.BoundedSemaphore(max_connections)
        self._stop_event = threading.Event()
        self._stats_lock = threading.Lock()
        self._stats = {
            "requests": 0,
            "fc01_reads": 0,
            "fc03_reads": 0,
            "fc05_writes": 0,
            "fc06_writes": 0,
            "exceptions": 0,
            "exception_responses": 0,
            "malformed_frames": 0,
        }
        super().__init__(server_address, _ModbusTCPHandler)


class ModbusTCPServer:
    """Background-threaded Modbus TCP server bound strictly to host:port."""

    def __init__(self, modbus_handler, host="127.0.0.1", port=0, max_connections=32, socket_timeout=5.0, frame_timeout=0.5):
        self._srv = _ThreadingModbusServer(
            (host, port), modbus_handler, max_connections=max_connections,
            socket_timeout=socket_timeout, frame_timeout=frame_timeout,
        )
        self.host, self.port = self._srv.server_address
        self._thread = None

    def start(self):
        if self._thread is None:
            self._thread = threading.Thread(target=self._srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            self._thread.start()
        return self

    def stop(self):
        self._srv._stop_event.set()
        if self._thread is not None:
            self._srv.shutdown()
            self._thread.join(timeout=2.0)
            self._thread = None
        self._srv.server_close()

    def stats(self):
        with self._srv._stats_lock:
            return dict(self._srv._stats)

    def __enter__(self):
        return self.start()

    def __exit__(self, *_):
        self.stop()


class ModbusTCPClient:
    """Synchronous Modbus TCP client with transaction matching and RTT telemetry."""

    def __init__(self, host="127.0.0.1", port=5020, unit_id=1, timeout=3.0):
        self.host = host
        self.port = port
        self.unit_id = unit_id
        self.timeout = timeout
        self._sock = None
        self._tx_id = 0
        self._lock = threading.Lock()
        self.rtts_ms = []
        self.counts = {"fc01": 0, "fc03": 0, "fc05": 0, "fc06": 0}

    def connect(self):
        if self._sock is None:
            self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
            self._sock.settimeout(self.timeout)
        return self

    def close(self):
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def _transact(self, pdu):
        with self._lock:
            self.connect()
            self._tx_id = (self._tx_id + 1) & 0xFFFF
            tx_id = self._tx_id
            frame = pack_mbap(tx_id, self.unit_id, pdu)
            t0 = time.perf_counter()
            self._sock.sendall(frame)
            header = _recv_exact(self._sock, MBAP_LEN)
            if not header or len(header) != MBAP_LEN:
                self.close()
                raise ModbusError("connection closed while reading MBAP header")
            r_tx, r_proto, r_len, r_unit = struct.unpack(">HHHB", header)
            pdu_len = r_len - 1
            if r_proto != 0 or not (1 <= pdu_len <= MAX_PDU_LEN):
                self.close()
                raise ModbusError(f"invalid MBAP response header: proto={r_proto} len={r_len}")
            resp_pdu = _recv_exact(self._sock, pdu_len)
            rtt_ms = (time.perf_counter() - t0) * 1000.0
            if not resp_pdu or len(resp_pdu) != pdu_len:
                self.close()
                raise ModbusError("truncated Modbus response PDU")
            if r_tx != tx_id or r_unit != self.unit_id:
                self.close()
                raise ModbusError(f"mismatched Modbus response: tx={r_tx}/{tx_id} unit={r_unit}/{self.unit_id}")
            self.rtts_ms.append(rtt_ms)
            if resp_pdu[0] & 0x80:
                code = resp_pdu[1] if len(resp_pdu) > 1 else EXC_SLAVE_DEVICE_FAILURE
                raise ModbusExceptionResponse(resp_pdu[0], code)
            return resp_pdu

    def read_coils(self, start, count):
        if not (1 <= count <= 2000):
            raise ValueError("count must be in 1..2000")
        resp = self._transact(struct.pack(">BHH", FC_READ_COILS, start, count))
        if len(resp) < 2 or resp[0] != FC_READ_COILS or len(resp) != 2 + resp[1]:
            raise ModbusError("malformed FC01 response")
        self.counts["fc01"] += 1
        return unpack_coils(resp[2:], count)

    def read_holding_registers(self, start, count):
        if not (1 <= count <= 125):
            raise ValueError("count must be in 1..125")
        resp = self._transact(struct.pack(">BHH", FC_READ_HOLDING_REGISTERS, start, count))
        if len(resp) != 2 + count * 2 or resp[0] != FC_READ_HOLDING_REGISTERS or resp[1] != count * 2:
            raise ModbusError("malformed FC03 response")
        self.counts["fc03"] += 1
        return list(struct.unpack(f">{count}H", resp[2:]))

    def write_single_coil(self, addr, on):
        raw = COIL_ON if on else COIL_OFF
        resp = self._transact(struct.pack(">BHH", FC_WRITE_SINGLE_COIL, addr, raw))
        if resp != struct.pack(">BHH", FC_WRITE_SINGLE_COIL, addr, raw):
            raise ModbusError("malformed FC05 response")
        self.counts["fc05"] += 1

    def write_single_register(self, addr, value):
        val = int(value) & 0xFFFF
        resp = self._transact(struct.pack(">BHH", FC_WRITE_SINGLE_REGISTER, addr, val))
        if resp != struct.pack(">BHH", FC_WRITE_SINGLE_REGISTER, addr, val):
            raise ModbusError("malformed FC06 response")
        self.counts["fc06"] += 1

    def stats(self):
        rtts = sorted(self.rtts_ms)
        med = rtts[len(rtts) // 2] if rtts else 0.0
        p99 = rtts[min(len(rtts) - 1, int(len(rtts) * 0.99))] if rtts else 0.0
        return {**self.counts, "total_packets": sum(self.counts.values()), "median_rtt_ms": round(med, 3), "p99_rtt_ms": round(p99, 3)}

    def __enter__(self):
        return self.connect()

    def __exit__(self, *_):
        self.close()
