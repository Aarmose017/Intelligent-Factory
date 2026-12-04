import hashlib
import hmac
import json
import os
import pathlib
import threading
import time
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException, Path, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from engine.incidents import move
from engine.log import _finite, now, write
from engine.policy import DEFAULT_PATH, load_composite_rules, load_policy, load_settings
from engine.respond import Responder
from engine.schema import Alert, ApprovalDecision
from engine.store import DEFAULT_DB, StateStore


def _load_viewer_key():
    key = os.environ.get("VIEWER_KEY")
    if key:
        return key.strip() or None
    tok = pathlib.Path("/certs/viewer.token")
    if tok.exists():
        try:
            return tok.read_text(encoding="utf-8").strip() or None
        except OSError:
            return None
    return None


RULES = load_policy()
COMPOSITE_RULES = load_composite_rules()
SETTINGS = load_settings()
_env_allowed = os.environ.get("ALLOWED_SUBSYSTEMS")
if _env_allowed:
    SETTINGS["allowed_subsystems"] = [s.strip() for s in _env_allowed.split(",") if s.strip()]
# Which policy made the decisions: logged at startup, tagged on live decisions and shown on /health.
POLICY_SHA256 = hashlib.sha256(pathlib.Path(DEFAULT_PATH).read_bytes()).hexdigest()
# Shared secret Team B sends in the X-Alert-Key header. Read from the environment, never stored in the repo.
# Set REQUIRE_AUTH=1 (as in Docker Compose) to fail closed if ALERT_KEY is missing.
KEY = (os.environ.get("ALERT_KEY") or "").strip() or None
# Separate secret for human operators approving/denying Tier 3 safe-state requests (separation of duties:
# a compromised detector holding ALERT_KEY cannot self-approve a Tier 3 plant stop).
OPERATOR_KEY = (os.environ.get("OPERATOR_KEY") or "").strip() or None
# Optional read-only key (auto-generated into /certs/viewer.token in Docker) for GET /approvals only.
VIEWER_KEY = _load_viewer_key()
MAX_BODY_BYTES = 16_384
MAX_FUTURE_SKEW_S = 5.0
MAX_SEEN = 10_000
MAX_INCIDENT_HISTORY = 2_000
MAX_REJECT_LOGS_PER_SEC = 50

# SQLite-backed live state so seen alert_ids, open incidents, rate-limit history, and Tier 3 approvals survive restarts.
STORE = StateStore(os.environ.get("STATE_DB") or DEFAULT_DB)
SEEN = {aid: None for aid in STORE.seen_ids()}
# No line attached directly to FastAPI, so Tier 2 and 3 are decided, persisted and logged; Tier 3 also
# opens a live operator approval gate polled by sim.live --live-approval or scripts/operator_cli.py.
RESPONDER = Responder(RULES, SETTINGS, policy_sha256=POLICY_SHA256, store=STORE,
                      composite_rules=COMPOSITE_RULES, max_history=MAX_INCIDENT_HISTORY)
# FastAPI runs sync handlers on a thread pool, and the incident list, SEEN and SQLite store are shared state.
_lock = threading.Lock()
_reject_lock = threading.Lock()
_reject_times = deque()
_reject_suppressed = 0


def _key_matches(actual, expected):
    return bool(actual and expected) and hmac.compare_digest(actual.encode(), expected.encode())


class _DuplicateKeyError(ValueError):
    pass


def _reject_dup_keys(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise _DuplicateKeyError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _sec_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Cache-Control", "no-store")
    return resp


def verify_startup_security():
    """Enforce optional expected policy hash and fail-closed auth flag at startup."""
    expected = os.environ.get("EXPECTED_POLICY_SHA256")
    if expected and not hmac.compare_digest(expected.strip().lower(), POLICY_SHA256.lower()):
        raise RuntimeError(f"policy sha256 mismatch: expected {expected[:12]}..., got {POLICY_SHA256[:12]}...")
    if KEY is not None and not KEY.strip():
        raise RuntimeError("ALERT_KEY cannot be blank or whitespace-only")
    if OPERATOR_KEY is not None and not OPERATOR_KEY.strip():
        raise RuntimeError("OPERATOR_KEY cannot be blank or whitespace-only")
    if VIEWER_KEY is not None and not VIEWER_KEY.strip():
        raise RuntimeError("VIEWER_KEY cannot be blank or whitespace-only")
    if os.environ.get("REQUIRE_AUTH") == "1" and not (KEY and KEY.strip()):
        raise RuntimeError("REQUIRE_AUTH=1 is set but ALERT_KEY is missing")
    if KEY and OPERATOR_KEY and hmac.compare_digest(KEY.encode(), OPERATOR_KEY.encode()):
        raise RuntimeError("OPERATOR_KEY must be distinct from ALERT_KEY (separation of duties)")
    if VIEWER_KEY and KEY and hmac.compare_digest(VIEWER_KEY.encode(), KEY.encode()):
        raise RuntimeError("VIEWER_KEY must be distinct from ALERT_KEY (separation of duties)")
    if VIEWER_KEY and OPERATOR_KEY and hmac.compare_digest(VIEWER_KEY.encode(), OPERATOR_KEY.encode()):
        raise RuntimeError("VIEWER_KEY must be distinct from OPERATOR_KEY (separation of duties)")


@asynccontextmanager
async def lifespan(app):
    verify_startup_security()
    write({}, None, event="startup", policy_sha256=POLICY_SHA256, rules_loaded=len(RULES),
          sender_key_required=KEY is not None)
    yield


app = FastAPI(title="Factory response layer", lifespan=lifespan)


def _sanitize_rejected_alert(body):
    """Keep only bounded scalar identifier fields from unvalidated rejected bodies so 422 logs cannot bloat disk."""
    if not isinstance(body, dict):
        return {}
    out = {}
    for key in ("alert_id", "incident_class", "affected_subsystem", "confidence"):
        val = body.get(key)
        if isinstance(val, str):
            out[key] = val[:256] + ("..." if len(val) > 256 else "")
        elif isinstance(val, (int, float)) and not isinstance(val, bool):
            out[key] = val
    return out


def _log_rejection(request, alert, reason, **extra):
    """Write a rejection audit entry subject to MAX_REJECT_LOGS_PER_SEC so floods cannot exhaust disk."""
    global _reject_suppressed
    now_mono = time.monotonic()
    should_log = False
    dropped = 0
    with _reject_lock:
        while _reject_times and now_mono - _reject_times[0] >= 1.0:
            _reject_times.popleft()
        if len(_reject_times) < MAX_REJECT_LOGS_PER_SEC:
            _reject_times.append(now_mono)
            dropped = _reject_suppressed
            _reject_suppressed = 0
            should_log = True
        else:
            _reject_suppressed += 1
    if should_log:
        if dropped:
            extra["suppressed_rejects"] = dropped
        write(_sanitize_rejected_alert(alert), None, request.state.received_at,
              event="rejected", reason=reason, **extra)


def _reject(request, alert, status, reason, **extra):
    """Return an error JSONResponse and log the rejection, capping disk writes during floods."""
    _log_rejection(request, alert, reason, **extra)
    return _sec_headers(JSONResponse({"detail": reason}, status_code=status))


def _log_expired(expired_rows):
    for row in expired_rows:
        write(
            {"alert_id": row["alert_id"], "incident_class": row["incident_class"],
             "affected_subsystem": row["subsystem"]},
            {"technique": row["technique"], "tier": 3},
            event="approval_expired",
            incident_id=row["incident_id"],
            reason="approval_timeout",
            policy_sha256=POLICY_SHA256,
        )


@app.middleware("http")
async def stamp_arrival(request: Request, call_next):
    # Stamped when the request reaches the server, before the body is read and
    # before FastAPI queues the handler on its thread pool. Stamping inside the
    # handler would hide that queue time and make our latency look smaller.
    request.state.received_at = now()
    request.state.received_clock = time.perf_counter()
    request.state.wall_now = time.time()
    path = request.url.path
    # Auth checks run before reading the body, so an unknown sender learns nothing about our schema.
    if KEY and path == "/alert" and not _key_matches(request.headers.get("x-alert-key", ""), KEY):
        return _reject(request, {}, 401, "missing or wrong sender key")
    if path.startswith("/approvals/") and request.method == "POST":
        if OPERATOR_KEY:
            if not _key_matches(request.headers.get("x-operator-key", ""), OPERATOR_KEY):
                return _reject(request, {}, 401, "missing or wrong operator key")
        elif KEY:
            return _reject(request, {}, 503, "operator key not configured")
    if (path == "/approvals" or path.startswith("/approvals/")) and request.method == "GET":
        if KEY or OPERATOR_KEY or VIEWER_KEY:
            ok = (
                _key_matches(request.headers.get("x-operator-key", ""), OPERATOR_KEY)
                or _key_matches(request.headers.get("x-alert-key", ""), KEY)
                or _key_matches(request.headers.get("x-viewer-key", ""), VIEWER_KEY)
            )
            if not ok:
                return _reject(request, {}, 401, "missing or wrong auth key")
    if path == "/alert" or (path.startswith("/approvals/") and request.method == "POST"):
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > MAX_BODY_BYTES:
            return _reject(request, {}, 413, "request body too large")
        # Stream chunks with a hard byte limit so Transfer-Encoding: chunked cannot exhaust RAM before 413.
        chunks = []
        total = 0
        async for chunk in request.stream():
            total += len(chunk)
            if total > MAX_BODY_BYTES:
                return _reject(request, {}, 413, "request body too large")
            chunks.append(chunk)
        request._body = b"".join(chunks)
        if request._body:
            try:
                json.loads(request._body.decode("utf-8"), object_pairs_hook=_reject_dup_keys)
            except _DuplicateKeyError as exc:
                return _reject(request, {}, 422, str(exc))
            except (UnicodeDecodeError, ValueError, RecursionError):
                pass  # non-duplicate parse errors fall through to FastAPI's validation handler
    return _sec_headers(await call_next(request))


@app.exception_handler(RequestValidationError)
async def log_rejected(request: Request, exc):
    # A body we refuse still gets a log line (rate-capped and field-bounded to prevent log-flood/amplification),
    # naming the failing fields so Team B can tell which alert broke the contract and why.
    fields = sorted({".".join(map(str, e["loc"][1:])) or "body" for e in exc.errors()})
    _log_rejection(request, exc.body, "request body failed validation", fields=fields)
    # The reply names what failed but never echoes the sender's input: echoing NaN/Infinity or a deeply nested body
    # crashed the encoder into a 500. loc, type and msg are enough for Team B to fix the alert.
    errors = [{k: v for k, v in e.items() if k != "input"} for e in exc.errors()]
    return JSONResponse({"detail": jsonable_encoder(_finite(errors))}, status_code=422)


@app.post("/alert")
def receive(alert: Alert, request: Request):
    alert = alert.model_dump()
    max_age = SETTINGS.get("max_alert_age_s")
    if max_age is not None:
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(alert["emitted_at"])).total_seconds()
        if age > max_age:
            return _reject(request, alert, 422, "alert is stale", age_s=round(age, 1))
        if age < -MAX_FUTURE_SKEW_S:
            return _reject(request, alert, 422, "alert timestamp is in the future", age_s=round(age, 1))
    approval = None
    with _lock:
        if alert["alert_id"] in SEEN:
            return _reject(request, alert, 409, "duplicate alert_id")
        SEEN[alert["alert_id"]] = None
        if len(SEEN) > MAX_SEEN:
            del SEEN[next(iter(SEEN))]
        if STORE is not None:
            STORE.record_seen(alert["alert_id"], request.state.wall_now, MAX_SEEN)
        # Use UTC epoch seconds for correlation so persisted incidents survive restarts; keep perf_counter for decision_ms.
        inc = RESPONDER.handle(alert, request.state.wall_now,
                               request.state.received_at, request.state.received_clock)
        if inc["tier"] == 3 and STORE is not None:
            _log_expired(STORE.expire_stale(request.state.wall_now))
            timeout_s = SETTINGS.get("approval_timeout_s", 30)
            approval, created = STORE.create_approval(
                inc["id"], alert["alert_id"], inc["incident_class"],
                inc["subsystem"], inc["technique"], request.state.wall_now, timeout_s,
            )
            if created:
                write(alert, {"technique": inc["technique"], "tier": 3}, request.state.received_at,
                      event="approval_requested", incident_id=inc["id"],
                      expires_at=approval["expires_at"], policy_sha256=POLICY_SHA256)
    if inc["technique"] is None:
        return {"decision": "no_rule_matched", "tier": inc["tier"], "incident_id": inc["id"]}
    reply = {"decision": "matched", "tier": inc["tier"], "rule": inc["technique"], "incident_id": inc["id"]}
    if approval is not None:
        reply["approval"] = approval["status"]
        reply["expires_at"] = approval["expires_at"]
    return reply


@app.get("/approvals")
def list_approvals():
    wall_now = time.time()
    with _lock:
        if STORE is None:
            return []
        _log_expired(STORE.expire_stale(wall_now))
        return STORE.list_approvals()


SQLITE_MAX_INT = 2**63 - 1


@app.get("/approvals/{incident_id}")
def get_approval(incident_id: int = Path(ge=1, le=SQLITE_MAX_INT)):
    wall_now = time.time()
    with _lock:
        if STORE is None:
            raise HTTPException(404, "approval store unavailable")
        _log_expired(STORE.expire_stale(wall_now))
        row = STORE.get_approval(incident_id)
    if row is None:
        raise HTTPException(404, "no tier 3 approval for this incident")
    return row


@app.post("/approvals/{incident_id}")
def decide_approval(body: ApprovalDecision, request: Request,
                    incident_id: int = Path(ge=1, le=SQLITE_MAX_INT)):
    wall_now = request.state.wall_now
    with _lock:
        if STORE is None:
            raise HTTPException(404, "approval store unavailable")
        _log_expired(STORE.expire_stale(wall_now))
        row, err = STORE.decide_approval(incident_id, body.decision, body.operator, body.reason, wall_now)
        if err == "not_found":
            raise HTTPException(404, "no tier 3 approval for this incident")
        if err is not None:
            raise HTTPException(409, f"approval is {err.replace('_', ' ')}")
        if row["status"] == "denied":
            # Resolve the live incident at denial time so an attacker cannot keep a denied incident
            # permanently open (and suppressing future Tier 3 alerts) by dripping alerts inside the window.
            inc = next((i for i in RESPONDER.incidents.all if i["id"] == incident_id), None)
            if inc is not None and inc["state"] != "resolved":
                move(inc, "resolved", wall_now)
                STORE.save_incident(inc)
        event = "operator_confirmed" if row["status"] == "approved" else "operator_denied"
        write(
            {"alert_id": row["alert_id"], "incident_class": row["incident_class"],
             "affected_subsystem": row["subsystem"]},
            {"technique": row["technique"], "tier": 3},
            request.state.received_at,
            event=event,
            incident_id=incident_id,
            operator=body.operator,
            reason=body.reason or None,
            policy_sha256=POLICY_SHA256,
        )
    return row


@app.get("/health")
def health():
    return {"status": "ok", "rules_loaded": len(RULES), "policy_sha256": POLICY_SHA256,
            "sender_key_required": KEY is not None}
