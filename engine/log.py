import hashlib
import json
import logging
import math
import os
import pathlib
import queue
import threading
import time
from datetime import datetime, timezone

# Anchored to the repo, not the working directory, so the log always lands in
# the same place no matter where uvicorn is started from.
LOG = pathlib.Path(__file__).resolve().parent.parent / "logs" / "response.jsonl"
_DEFAULT_LOG = LOG
GENESIS_HASH = "0" * 64

logger = logging.getLogger(__name__)

# FastAPI runs sync handlers in a thread pool. Appending from several threads at
# once is not atomic on Windows and large entries get lost or interleaved.
_lock = threading.Lock()
# Cache last hash per log path (keyed by resolved path and file size) so restarts or
# switched paths stay chained without re-reading the whole file on every write.
_chain_state = {}

# Optional asynchronous shipper to the separate append-only log collector (fail-open: never blocks /alert decisions).
_ship_lock = threading.Lock()
_shipper = None


def now():
    """UTC timestamp in ISO 8601. Used for every time we record ourselves."""
    return datetime.now(timezone.utc).isoformat()


def _finite(value, _depth=0):
    """Replace NaN/infinity with strings and cap nesting depth so every line stays valid JSON and never recurses."""
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if _depth >= 32:
        return "<nested_too_deep>"
    if isinstance(value, dict):
        return {k: _finite(v, _depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_finite(v, _depth + 1) for v in value]
    return value


def compute_entry_hash(entry):
    """Deterministic SHA-256 over all fields except entry_hash."""
    body = {k: v for k, v in entry.items() if k != "entry_hash"}
    canonical = json.dumps(_finite(body), sort_keys=True, separators=(",", ":"), default=str, allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _valid_hex64(val):
    return isinstance(val, str) and len(val) == 64 and all(c in "0123456789abcdef" for c in val)


def _last_hash(path):
    """Return the last valid entry_hash in `path`, or GENESIS_HASH if new or pre-chain legacy lines.

    Scans backwards in chunks from EOF and skips any torn/unparseable trailing crash fragment so a
    SIGKILL mid-write never silently resets the hash chain back to GENESIS_HASH.
    """
    if not path.exists():
        return GENESIS_HASH
    size = path.stat().st_size
    key = str(path.resolve())
    cached = _chain_state.get(key)
    if cached and cached[0] == size:
        return cached[1]
    if size == 0:
        return GENESIS_HASH
    try:
        chunk_size = 65_536
        pos = size
        carry = b""
        with path.open("rb") as f:
            while pos > 0:
                step = min(chunk_size, pos)
                pos -= step
                f.seek(pos)
                data = f.read(step) + carry
                lines = data.splitlines()
                if pos > 0 and lines:
                    carry = lines[0]
                    lines = lines[1:]
                else:
                    carry = b""
                for raw in reversed(lines):
                    if not raw.strip():
                        continue
                    try:
                        last = json.loads(raw.decode("utf-8"), parse_constant=_reject_nonfinite)
                    except (UnicodeDecodeError, ValueError):
                        continue  # skip torn trailing fragment after crash; find last committed entry
                    if isinstance(last, dict):
                        eh = last.get("entry_hash")
                        if _valid_hex64(eh):
                            return eh
                        return GENESIS_HASH  # pre-chain legacy line
    except OSError:
        pass
    return GENESIS_HASH


def _reject_nonfinite(token):
    raise ValueError(f"non-standard JSON constant not allowed in audit log: {token}")


def verify_chain(path, require_chained=True):
    """Verify hash chain integrity of a JSONL log file.
    Returns (ok, checked_count, legacy_count, error_message).
    When require_chained=True (default), an empty or legacy-only file with zero chained entries fails
    verification so truncating/wiping chained log lines cannot pass silently."""
    p = pathlib.Path(path)
    if not p.exists():
        return False, 0, 0, f"file not found: {p}"
    try:
        raw_lines = p.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as e:
        return False, 0, 0, f"unreadable or corrupt log encoding: {e}"
    expected_prev = GENESIS_HASH
    checked = 0
    legacy = 0
    started = False
    for lineno, raw in enumerate(raw_lines, 1):
        if not raw.strip():
            continue
        try:
            entry = json.loads(raw, parse_constant=_reject_nonfinite)
        except ValueError as e:
            return False, checked, legacy, f"line {lineno}: invalid JSON ({e})"
        if not isinstance(entry, dict):
            return False, checked, legacy, f"line {lineno}: entry is not a JSON object"
        if "entry_hash" not in entry:
            if started:
                return False, checked, legacy, f"line {lineno}: missing entry_hash after chain started"
            legacy += 1
            continue
        started = True
        if entry.get("prev_hash") != expected_prev:
            return False, checked, legacy, (
                f"line {lineno}: broken prev_hash (expected {expected_prev[:12]}..., got {str(entry.get('prev_hash'))[:12]}...)"
            )
        recomputed = compute_entry_hash(entry)
        if entry.get("entry_hash") != recomputed:
            return False, checked, legacy, (
                f"line {lineno}: tampered entry_hash (expected {recomputed[:12]}..., got {str(entry.get('entry_hash'))[:12]}...)"
            )
        expected_prev = recomputed
        checked += 1
    if require_chained and checked == 0:
        return False, 0, legacy, "no hash-chained entries found (empty or truncated log)"
    return True, checked, legacy, None


def write(alert, rule, received_at=None, decision_ms=None, **extra):
    """Append one hash-chained JSON object per line. Every measurement later reads this file.

    emitted_at and observed_at come from Team B's alert. received_at is when our
    receiver got it, logged_at is when the decision was written. Keeping all four
    lets Sprint 4 split detector latency from ours. decision_ms is our own time
    from receipt to decision, taken from a monotonic clock, so it is not affected
    by clock changes or by the coarse wall clock on older Python on Windows.

    A log failure is reported and swallowed. Losing one line is bad, but taking
    the response layer down because a disk is full is worse.
    """
    if not isinstance(alert, dict):
        alert = {}
    if not isinstance(rule, dict):
        rule = {}
    entry = {
        "logged_at": now(),
        "received_at": received_at,
        "emitted_at": alert.get("emitted_at"),
        "observed_at": alert.get("observed_at"),
        "decision_ms": decision_ms,
        "alert_id": alert.get("alert_id"),
        "incident_class": alert.get("incident_class"),
        "confidence": alert.get("confidence"),
        "affected_subsystem": alert.get("affected_subsystem"),
        "rule": rule.get("technique"),
        "tier": rule.get("tier"),
        **extra,  # incident events: event, incident_id, sim time t, and the tier actually used
    }
    try:
        with _lock:
            entry["prev_hash"] = _last_hash(LOG)
            entry["entry_hash"] = compute_entry_hash(entry)
            line = json.dumps(_finite(entry), default=str, allow_nan=False)
            LOG.parent.mkdir(parents=True, exist_ok=True)
            prefix = ""
            if LOG.exists() and LOG.stat().st_size > 0:
                with LOG.open("rb") as rf:
                    rf.seek(-1, os.SEEK_END)
                    if rf.read(1) != b"\n":
                        prefix = "\n"  # separate from any torn crash line instead of corrupting the new entry
            # newline="\n" keeps line endings the same on Windows and Linux.
            with LOG.open("a", encoding="utf-8", newline="\n") as f:
                f.write(prefix + line + "\n")
            _chain_state[str(LOG.resolve())] = (LOG.stat().st_size, entry["entry_hash"])
            # Enqueue inside _lock (non-blocking put_nowait) so FIFO shipping order strictly matches chain order.
            _enqueue_ship(line)
    except (OSError, TypeError, ValueError, RecursionError):
        logger.exception("could not write response log entry for alert %s", entry["alert_id"])
    return entry


class _AsyncWormShipper:
    """Background FIFO log shipper to the separate append-only log collector (fail-open, bounded queue).

    - On transient network errors or 5xx outages, retains the head entry and retries with capped
      backoff so chain continuity is preserved once the collector recovers.
    - If a prolonged outage overflows max_queue, streams the dropped contiguous range directly
      from the local JSONL log file once the collector recovers so the collector's chain self-heals
      without permanent 409 wedging (while genuine local-wipe forks still fail with 409).
    """

    def __init__(self, url, key=None, ca_cert=None, client_cert=None, client_key=None,
                 max_queue=4096, post_fn=None, retry_base_s=0.2, retry_max_s=2.0, log_path=None):
        self.url = url
        self.key = key
        self.ca_cert = ca_cert
        self.client_cert = client_cert
        self.client_key = client_key
        self._post_fn = post_fn
        self._retry_base_s = retry_base_s
        self._retry_max_s = retry_max_s
        self._log_path = pathlib.Path(log_path) if log_path is not None else None
        self._q = queue.Queue(maxsize=max_queue)
        self._stop = threading.Event()
        self._stats_lock = threading.Lock()
        self._overflowed = False
        self._last_shipped_hash = GENESIS_HASH
        self._stats = {"shipped": 0, "dropped": 0, "errors": 0, "forks": 0, "retries": 0, "recovered_from_disk": 0}
        self._thread = threading.Thread(target=self._run, name="worm-log-shipper", daemon=True)
        self._thread.start()

    def enqueue(self, line_bytes):
        try:
            self._q.put_nowait(line_bytes)
        except queue.Full:
            with self._stats_lock:
                self._stats["dropped"] += 1
                self._overflowed = True

    def _make_client(self):
        import httpx
        from engine.tls import tls_context

        ctx = tls_context(self.ca_cert, self.client_cert, self.client_key) if self.ca_cert else None
        return httpx.Client(verify=ctx, timeout=2.0) if ctx is not None else httpx.Client(timeout=2.0)

    def _send_one(self, raw, headers, client_box):
        """Send one entry with interruptible exponential backoff on transient outages.
        Returns (status_code_or_None, expected_prev_or_None).
        """
        backoff = self._retry_base_s
        while True:
            exp_prev = None
            if self._post_fn is not None:
                try:
                    res = self._post_fn(self.url, raw, headers)
                    if isinstance(res, tuple):
                        status = res[0]
                        if isinstance(res[1], dict):
                            exp_prev = res[1].get("expected_prev")
                    else:
                        status = res
                except Exception:
                    status = None
            else:
                if client_box[0] is None:
                    client_box[0] = self._make_client()
                try:
                    r = client_box[0].post(self.url, content=raw, headers=headers)
                    status = r.status_code
                    if status == 409:
                        try:
                            exp_prev = r.json().get("expected_prev")
                        except ValueError:
                            exp_prev = None
                except Exception:
                    status = None
                    try:
                        client_box[0].close()
                    except Exception:
                        pass
                    client_box[0] = None

            if status == 200:
                with self._stats_lock:
                    self._stats["shipped"] += 1
                return 200, None
            if status is not None and 400 <= status < 500:
                with self._stats_lock:
                    if status == 409:
                        self._stats["forks"] += 1
                    else:
                        self._stats["errors"] += 1
                return status, exp_prev

            with self._stats_lock:
                self._stats["retries"] += 1
            if self._stop.wait(backoff):
                with self._stats_lock:
                    self._stats["errors"] += 1
                return None, None
            backoff = min(self._retry_max_s, backoff * 2.0)

    def _catchup_from_disk(self, headers, client_box, stop_before_hash=None):
        """Stream entries from local JSONL after self._last_shipped_hash to heal queue-overflow gaps."""
        path = self._log_path if self._log_path is not None else LOG
        if not path or not path.exists():
            return False
        with self._stats_lock:
            dropped_snapshot = self._stats["dropped"]
        want_prev = self._last_shipped_hash
        found = False
        saw_tip = (want_prev == GENESIS_HASH)
        try:
            with path.open("rb") as f:
                for raw_line in f:
                    stripped = raw_line.strip()
                    if not stripped:
                        continue
                    try:
                        obj = json.loads(stripped.decode("utf-8"), parse_constant=_reject_nonfinite)
                    except (UnicodeDecodeError, ValueError):
                        continue
                    if not isinstance(obj, dict):
                        continue
                    eh = obj.get("entry_hash")
                    ph = obj.get("prev_hash")
                    if not (_valid_hex64(eh) and _valid_hex64(ph)):
                        continue
                    if eh == want_prev:
                        saw_tip = True
                        continue
                    if not found:
                        if ph != want_prev:
                            continue
                        found = True
                    if stop_before_hash is not None and eh == stop_before_hash:
                        break
                    if ph != self._last_shipped_hash:
                        break
                    status, _ = self._send_one(stripped, headers, client_box)
                    if status != 200:
                        return False
                    self._last_shipped_hash = eh
                    with self._stats_lock:
                        self._stats["recovered_from_disk"] += 1
        except OSError:
            return False
        if found or saw_tip:
            with self._stats_lock:
                if self._stats["dropped"] == dropped_snapshot:
                    self._overflowed = False
        return found or saw_tip

    def _run(self):
        client_box = [None]
        headers = {"Content-Type": "application/json"}
        if self.key:
            headers["X-Log-Ship-Key"] = self.key
        try:
            while not self._stop.is_set() or not self._q.empty():
                try:
                    raw = self._q.get(timeout=0.05)
                except queue.Empty:
                    with self._stats_lock:
                        need_heal = self._overflowed
                    if need_heal and not self._stop.is_set():
                        self._catchup_from_disk(headers, client_box, stop_before_hash=None)
                    continue
                try:
                    raw_prev = None
                    raw_hash = None
                    try:
                        parsed = json.loads(raw.decode("utf-8"), parse_constant=_reject_nonfinite)
                        if isinstance(parsed, dict):
                            raw_prev = parsed.get("prev_hash")
                            raw_hash = parsed.get("entry_hash")
                    except (UnicodeDecodeError, ValueError):
                        pass

                    with self._stats_lock:
                        need_heal = self._overflowed
                    if need_heal and _valid_hex64(raw_prev) and raw_prev != self._last_shipped_hash:
                        self._catchup_from_disk(headers, client_box, stop_before_hash=raw_hash)

                    status, exp_prev = self._send_one(raw, headers, client_box)
                    if status == 409 and _valid_hex64(exp_prev) and exp_prev != raw_prev:
                        # Possible crash-gap after SIGKILL: if intact local JSONL chains continuously from
                        # collector's expected_prev up to raw_prev, replay the unshipped gap and retry raw.
                        self._last_shipped_hash = exp_prev
                        if (self._catchup_from_disk(headers, client_box, stop_before_hash=raw_hash)
                                and self._last_shipped_hash == raw_prev):
                            status, _ = self._send_one(raw, headers, client_box)
                    if status == 200 and _valid_hex64(raw_hash):
                        self._last_shipped_hash = raw_hash
                        with self._stats_lock:
                            if self._overflowed and self._q.empty():
                                need_tail_heal = True
                            else:
                                need_tail_heal = False
                        if need_tail_heal and not self._stop.is_set():
                            self._catchup_from_disk(headers, client_box, stop_before_hash=None)
                finally:
                    self._q.task_done()
        finally:
            if client_box[0] is not None:
                client_box[0].close()

    def flush(self, timeout=5.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._stats_lock:
                still_overflow = self._overflowed
            if self._q.unfinished_tasks == 0 and not still_overflow:
                return True
            time.sleep(0.02)
        with self._stats_lock:
            still_overflow = self._overflowed
        return self._q.unfinished_tasks == 0 and not still_overflow

    def close(self, timeout=2.0):
        self._stop.set()
        self._thread.join(timeout=timeout)

    def stats(self):
        with self._stats_lock:
            return {**self._stats, "pending": self._q.qsize()}


def _default_ship_key():
    val = os.environ.get("LOG_SHIP_KEY")
    if val and val.strip():
        return val.strip()
    tok = pathlib.Path("/certs/shipper.token")
    if tok.exists():
        try:
            return tok.read_text(encoding="utf-8").strip() or None
        except OSError:
            return None
    return None


def configure_shipper(url=None, key=None, ca_cert=None, client_cert=None, client_key=None,
                      post_fn=None, retry_base_s=0.2, retry_max_s=2.0):
    """Explicitly configure or disable (url=None) the background WORM log shipper."""
    global _shipper
    with _ship_lock:
        old = _shipper
        _shipper = None
    if old is not None:
        old.close()
    if not url:
        return None
    shipper = _AsyncWormShipper(
        url=url,
        key=key if key is not None else _default_ship_key(),
        ca_cert=ca_cert,
        client_cert=client_cert,
        client_key=client_key,
        post_fn=post_fn,
        retry_base_s=retry_base_s,
        retry_max_s=retry_max_s,
    )
    with _ship_lock:
        _shipper = shipper
    return shipper


def _get_shipper():
    global _shipper
    if _shipper is not None:
        return _shipper
    url = os.environ.get("LOG_COLLECTOR_URL")
    if not url:
        return None
    # Auto-shipping from LOG_COLLECTOR_URL applies only to the live receiver log (logs/response.jsonl),
    # never to offline replays (sim.replay, receiver.folder) that redirect log.LOG inside the container.
    if LOG.resolve() != _DEFAULT_LOG.resolve():
        return None
    with _ship_lock:
        if _shipper is None:
            in_docker = pathlib.Path("/certs/shipper.crt").exists()
            ca = os.environ.get("LOG_SHIP_CA_CERT", "/certs/ca.crt" if in_docker else None)
            crt = os.environ.get("LOG_SHIP_CLIENT_CERT", "/certs/shipper.crt" if in_docker else None)
            ckey = os.environ.get("LOG_SHIP_CLIENT_KEY", "/certs/shipper.key" if in_docker else None)
            _shipper = _AsyncWormShipper(url=url, key=_default_ship_key(),
                                         ca_cert=ca, client_cert=crt, client_key=ckey,
                                         log_path=_DEFAULT_LOG)
        return _shipper


def _enqueue_ship(line):
    shipper = _get_shipper()
    if shipper is not None:
        if shipper._log_path is not None and LOG.resolve() != shipper._log_path.resolve():
            return
        shipper.enqueue(line.encode("utf-8"))


def flush_shipper(timeout=5.0):
    with _ship_lock:
        s = _shipper
    return s.flush(timeout=timeout) if s is not None else True


def shipper_stats():
    with _ship_lock:
        s = _shipper
    return s.stats() if s is not None else None
