"""Append-only log collector that keeps a second copy of the hash-chained audit log.

Reduces local audit log deletion/rewrite risk (R5). It runs on the same host as the receiver,
so it does not protect against an attacker who controls the host:
- Runs in a separate container/process with its own isolated storage volume (`logs_worm`),
  never mounted into the receiver container.
- Exposes strictly append-only POST /ingest (NO delete, overwrite, or truncate endpoints)
  plus read-only GET /verify and GET /health.
- Enforces separation of duties: X-Log-Ship-Key can only POST /ingest; X-Log-Read-Key can only GET /verify.
- Independently recomputes SHA-256 entry_hash (422 on tamper) and enforces strict chain continuity
  prev_hash == last_hash (409 chain_fork_detected on local truncation or rewrite from line 1),
  recording tamper/fork alarms into its own rate-capped alerts.jsonl.
"""
from collections import OrderedDict, deque
from contextlib import asynccontextmanager
import hmac
import json
import os
import pathlib
import re
import threading
import time

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from engine.log import GENESIS_HASH, _finite, _reject_nonfinite, compute_entry_hash, now, verify_chain

DEFAULT_WORM_DIR = pathlib.Path(__file__).resolve().parent.parent / "logs" / "worm"
MAX_INGEST_BYTES = 16_384
MAX_SEEN_HASHES = 10_000
MAX_ALERT_LOGS_PER_SEC = 50
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _load_secret(env_name, token_path):
    val = os.environ.get(env_name)
    if val and val.strip():
        return val.strip()
    p = pathlib.Path(token_path)
    if p.exists():
        try:
            return p.read_text(encoding="utf-8").strip() or None
        except OSError:
            return None
    return None


def _key_matches(actual, expected):
    return bool(actual and expected) and hmac.compare_digest(actual.encode(), expected.encode())


def _reject_dup_keys(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _sec_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Cache-Control", "no-store")
    return resp


def _append_jsonl_line(path, line, fsync=False):
    prefix = ""
    if path.exists() and path.stat().st_size > 0:
        with path.open("rb") as rf:
            rf.seek(-1, os.SEEK_END)
            if rf.read(1) != b"\n":
                prefix = "\n"
    with path.open("a", encoding="utf-8", newline="\n") as f:
        f.write(prefix + line + "\n")
        f.flush()
        if fsync:
            try:
                os.fsync(f.fileno())
            except OSError:
                pass


class WormLogStore:
    """Thread-safe, append-only WORM log store with cryptographic chain continuity verification."""

    def __init__(self, worm_dir=DEFAULT_WORM_DIR):
        self.dir = pathlib.Path(worm_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.audit_path = self.dir / "audit.jsonl"
        self.alerts_path = self.dir / "alerts.jsonl"
        self._lock = threading.Lock()
        self._alert_times = deque()
        self._alert_suppressed = 0
        self.last_hash = GENESIS_HASH
        self.alerts_last_hash = GENESIS_HASH
        self.count = 0
        self.forks_detected = 0
        self.tamper_attempts = 0
        self.seen_hashes = OrderedDict()
        self._load_existing()

    def _load_existing(self):
        if self.alerts_path.exists() and self.alerts_path.stat().st_size > 0:
            for raw in reversed(self.alerts_path.read_text(encoding="utf-8", errors="replace").splitlines()):
                if not raw.strip():
                    continue
                try:
                    eh = json.loads(raw, parse_constant=_reject_nonfinite).get("entry_hash")
                    if isinstance(eh, str) and HEX64.match(eh):
                        self.alerts_last_hash = eh
                        break
                except ValueError:
                    continue  # skip torn trailing fragment after crash; keep searching backwards
        if not self.audit_path.exists() or self.audit_path.stat().st_size == 0:
            return
        ok, checked, _legacy, err = verify_chain(self.audit_path, require_chained=False)
        if not ok:
            raise RuntimeError(f"existing WORM audit log is corrupt: {err}")
        for raw in self.audit_path.read_text(encoding="utf-8").splitlines():
            if not raw.strip():
                continue
            entry = json.loads(raw, parse_constant=_reject_nonfinite)
            eh = entry.get("entry_hash")
            if isinstance(eh, str) and HEX64.match(eh):
                self.last_hash = eh
                self._remember_hash(eh)
        self.count = checked

    def _remember_hash(self, h):
        self.seen_hashes[h] = None
        while len(self.seen_hashes) > MAX_SEEN_HASHES:
            self.seen_hashes.popitem(last=False)

    def _record_alert(self, kind, detail, **extra):
        """Append a rate-capped, SHA-256 hash-chained security alarm to alerts.jsonl."""
        now_mono = time.monotonic()
        while self._alert_times and now_mono - self._alert_times[0] >= 1.0:
            self._alert_times.popleft()
        if len(self._alert_times) >= MAX_ALERT_LOGS_PER_SEC:
            self._alert_suppressed += 1
            return
        self._alert_times.append(now_mono)
        dropped = self._alert_suppressed
        self._alert_suppressed = 0
        rec = {
            "logged_at": now(),
            "event": kind,
            "detail": detail,
            "collector_last_hash": self.last_hash,
            "collector_entries": self.count,
            **extra,
            "prev_hash": self.alerts_last_hash,
        }
        if dropped:
            rec["suppressed_alerts"] = dropped
        rec["entry_hash"] = compute_entry_hash(rec)
        try:
            line = json.dumps(_finite(rec), default=str, allow_nan=False)
            _append_jsonl_line(self.alerts_path, line, fsync=False)
            self.alerts_last_hash = rec["entry_hash"]
        except OSError:
            pass

    def record_security_event(self, kind, detail, **extra):
        """Thread-safe entrypoint for middleware auth/method intrusion alarms."""
        with self._lock:
            self.tamper_attempts += 1
            self._record_alert(kind, detail, **extra)

    def ingest(self, entry):
        """Verify and append one hash-chained log entry. Returns (http_status, payload_dict)."""
        if not isinstance(entry, dict):
            with self._lock:
                self.tamper_attempts += 1
                self._record_alert("tamper_rejected", "entry must be a JSON object")
            return 422, {"detail": "entry must be a JSON object"}

        prev_hash = entry.get("prev_hash")
        entry_hash = entry.get("entry_hash")
        if not (isinstance(prev_hash, str) and HEX64.match(prev_hash)
                and isinstance(entry_hash, str) and HEX64.match(entry_hash)):
            with self._lock:
                self.tamper_attempts += 1
                self._record_alert("tamper_rejected", "missing or malformed SHA-256 hash fields")
            return 422, {"detail": "missing or malformed prev_hash / entry_hash"}

        recomputed = compute_entry_hash(entry)
        if not hmac.compare_digest(entry_hash, recomputed):
            with self._lock:
                self.tamper_attempts += 1
                self._record_alert("tamper_rejected", "entry_hash mismatch",
                                   got_hash=entry_hash[:16], expected_hash=recomputed[:16])
            return 422, {"detail": "tampered entry_hash"}

        with self._lock:
            # Idempotent retry handling: already stored entry_hash succeeds without duplicating.
            if entry_hash in self.seen_hashes:
                return 200, {"status": "duplicate_ok", "entries": self.count, "last_hash": self.last_hash}

            # Strict chain continuity: catches local truncation or full rewrite from line 1.
            if not hmac.compare_digest(prev_hash, self.last_hash):
                self.forks_detected += 1
                self._record_alert(
                    "chain_fork_detected",
                    "incoming prev_hash does not match WORM chain tip (possible local log wipe/truncation)",
                    got_prev=prev_hash[:16],
                    expected_prev=self.last_hash[:16],
                    got_entry=entry_hash[:16],
                )
                return 409, {
                    "detail": "chain fork or gap detected",
                    "expected_prev": self.last_hash,
                    "got_prev": prev_hash,
                }

            line = json.dumps(_finite(entry), default=str, allow_nan=False)
            _append_jsonl_line(self.audit_path, line, fsync=True)
            self.last_hash = entry_hash
            self.count += 1
            self._remember_hash(entry_hash)
            return 200, {"status": "appended", "entries": self.count, "last_hash": self.last_hash}

    def verify(self):
        with self._lock:
            size = self.audit_path.stat().st_size if self.audit_path.exists() else 0
            snap_last = self.last_hash
            snap_forks = self.forks_detected
            snap_tampers = self.tamper_attempts
        if size == 0:
            return {
                "ok": True,
                "entries": 0,
                "last_hash": snap_last,
                "forks_detected": snap_forks,
                "tamper_attempts": snap_tampers,
                "error": None,
            }
        # Verify committed prefix up to `size` streaming outside self._lock so GET /verify never blocks POST /ingest.
        expected_prev = GENESIS_HASH
        checked = 0
        err = None
        ok = True
        try:
            with self.audit_path.open("rb") as f:
                remaining = size
                lineno = 0
                while remaining > 0:
                    raw = f.readline(remaining)
                    if not raw:
                        break
                    remaining -= len(raw)
                    lineno += 1
                    if not raw.strip():
                        continue
                    try:
                        entry = json.loads(raw.decode("utf-8"), parse_constant=_reject_nonfinite)
                    except (UnicodeDecodeError, ValueError) as e:
                        ok, err = False, f"line {lineno}: invalid JSON ({e})"
                        break
                    if not isinstance(entry, dict) or "entry_hash" not in entry:
                        ok, err = False, f"line {lineno}: missing entry_hash"
                        break
                    if entry.get("prev_hash") != expected_prev:
                        ok, err = False, f"line {lineno}: broken prev_hash"
                        break
                    recomputed = compute_entry_hash(entry)
                    if entry.get("entry_hash") != recomputed:
                        ok, err = False, f"line {lineno}: tampered entry_hash"
                        break
                    expected_prev = recomputed
                    checked += 1
        except OSError as e:
            ok, err = False, f"unreadable audit log: {e}"
        if ok and checked == 0:
            ok, err = False, "no hash-chained entries found (empty or truncated log)"
        return {
            "ok": ok,
            "entries": checked,
            "last_hash": expected_prev if ok else snap_last,
            "forks_detected": snap_forks,
            "tamper_attempts": snap_tampers,
            "error": err,
        }


SHIP_KEY = _load_secret("LOG_SHIP_KEY", "/certs/shipper.token")
READ_KEY = _load_secret("LOG_READ_KEY", "/certs/collector_reader.token")
STORE = WormLogStore(os.environ.get("WORM_DIR") or DEFAULT_WORM_DIR)


def verify_startup_security():
    if SHIP_KEY is not None and not SHIP_KEY.strip():
        raise RuntimeError("LOG_SHIP_KEY cannot be blank or whitespace-only")
    if READ_KEY is not None and not READ_KEY.strip():
        raise RuntimeError("LOG_READ_KEY cannot be blank or whitespace-only")
    if os.environ.get("REQUIRE_AUTH") == "1":
        if not (SHIP_KEY and SHIP_KEY.strip()):
            raise RuntimeError("REQUIRE_AUTH=1 is set but LOG_SHIP_KEY / shipper.token is missing")
        if not (READ_KEY and READ_KEY.strip()):
            raise RuntimeError("REQUIRE_AUTH=1 is set but LOG_READ_KEY / collector_reader.token is missing")
    if SHIP_KEY and READ_KEY and hmac.compare_digest(SHIP_KEY.encode(), READ_KEY.encode()):
        raise RuntimeError("LOG_READ_KEY must be distinct from LOG_SHIP_KEY (separation of duties)")


@asynccontextmanager
async def lifespan(app):
    verify_startup_security()
    yield


app = FastAPI(title="Factory response WORM log collector", lifespan=lifespan)


@app.middleware("http")
async def guard_collector(request: Request, call_next):
    path = request.url.path
    # Log destructive / disallowed HTTP method probes against WORM collector.
    if request.method in ("DELETE", "PUT", "PATCH"):
        await run_in_threadpool(STORE.record_security_event, "method_rejected", f"disallowed {request.method} attempt on WORM collector", path=path)
        return _sec_headers(JSONResponse({"detail": "method not allowed on append-only WORM collector"}, status_code=405))
    # Auth runs before reading body. Shipper key can ONLY ingest; reader key can ONLY verify.
    if path == "/ingest" and request.method == "POST":
        if SHIP_KEY and not _key_matches(request.headers.get("x-log-ship-key", ""), SHIP_KEY):
            await run_in_threadpool(STORE.record_security_event, "auth_rejected", "missing or wrong log ship key", path=path)
            return _sec_headers(JSONResponse({"detail": "missing or wrong log ship key"}, status_code=401))
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > MAX_INGEST_BYTES:
            return _sec_headers(JSONResponse({"detail": "ingest payload too large"}, status_code=413))
        chunks = []
        total = 0
        async for chunk in request.stream():
            total += len(chunk)
            if total > MAX_INGEST_BYTES:
                return _sec_headers(JSONResponse({"detail": "ingest payload too large"}, status_code=413))
            chunks.append(chunk)
        request._body = b"".join(chunks)
    elif path == "/verify" and request.method == "GET":
        if READ_KEY and not _key_matches(request.headers.get("x-log-read-key", ""), READ_KEY):
            await run_in_threadpool(STORE.record_security_event, "auth_rejected", "missing or wrong log read key", path=path)
            return _sec_headers(JSONResponse({"detail": "missing or wrong log read key"}, status_code=401))
    return _sec_headers(await call_next(request))


@app.post("/ingest")
async def ingest_entry(request: Request):
    raw = await request.body()
    try:
        entry = json.loads(raw.decode("utf-8"), parse_constant=_reject_nonfinite, object_pairs_hook=_reject_dup_keys)
    except (UnicodeDecodeError, ValueError, RecursionError):
        await run_in_threadpool(STORE.record_security_event, "tamper_rejected", "invalid or ambiguous JSON ingest payload")
        return JSONResponse({"detail": "invalid JSON payload"}, status_code=422)
    # Offload blocking self._lock + os.fsync() to FastAPI's thread pool so uvicorn's event loop never stalls.
    status, body = await run_in_threadpool(STORE.ingest, entry)
    return JSONResponse(body, status_code=status)


@app.get("/verify")
def verify_worm():
    return STORE.verify()


@app.get("/health")
def health():
    return {
        "status": "ok",
        "entries": STORE.count,
        "last_hash": STORE.last_hash[:16],
        "forks_detected": STORE.forks_detected,
        "tamper_attempts": STORE.tamper_attempts,
    }
