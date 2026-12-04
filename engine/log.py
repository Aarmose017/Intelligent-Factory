import hashlib
import json
import logging
import math
import pathlib
import threading
from datetime import datetime, timezone

# Anchored to the repo, not the working directory, so the log always lands in
# the same place no matter where uvicorn is started from.
LOG = pathlib.Path(__file__).resolve().parent.parent / "logs" / "response.jsonl"
GENESIS_HASH = "0" * 64

logger = logging.getLogger(__name__)

# FastAPI runs sync handlers in a thread pool. Appending from several threads at
# once is not atomic on Windows and large entries get lost or interleaved.
_lock = threading.Lock()
# Cache last hash per log path (keyed by resolved path and file size) so restarts or
# switched paths stay chained without re-reading the whole file on every write.
_chain_state = {}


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


def _last_hash(path):
    """Return the last entry_hash in `path`, or GENESIS_HASH if new or pre-chain legacy lines."""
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
        lines = path.read_text(encoding="utf-8").splitlines()
        for raw in reversed(lines):
            if raw.strip():
                last = json.loads(raw)
                return last.get("entry_hash") or GENESIS_HASH
    except (OSError, ValueError):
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
            # newline="\n" keeps line endings the same on Windows and Linux.
            with LOG.open("a", encoding="utf-8", newline="\n") as f:
                f.write(line + "\n")
            _chain_state[str(LOG.resolve())] = (LOG.stat().st_size, entry["entry_hash"])
    except (OSError, TypeError, ValueError, RecursionError):
        logger.exception("could not write response log entry for alert %s", entry["alert_id"])
    return entry
