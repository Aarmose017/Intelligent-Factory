"""Read-only dashboard for the response layer. It serves ui/index.html and the files the page shows, and never
writes anything: the logs, the policy and the replay results are only read.

    uvicorn ui.server:app --port 8050      # then open http://127.0.0.1:8050
"""
import json
import os
import pathlib
import random
from typing import Literal

import httpx
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from engine.policy import load_composite_rules, load_policy, load_settings
from engine.tls import tls_context

ROOT = pathlib.Path(__file__).resolve().parent.parent
UI = ROOT / "ui"
REPLAY = ROOT / "logs" / "replay"
# Only these files can be asked for by name, so a request cannot reach anything else on disk.
LOGS = {"live": ROOT / "logs" / "response.jsonl", "scenario": ROOT / "logs" / "scenario.jsonl"}
RECEIVER = os.environ.get("RECEIVER_URL", "http://127.0.0.1:8000")
# shortcut: attack lengths copied from sim/replay.py ATTACKS, update both if an attack changes length.
ATTACK_LENGTH = {"drift": 40, "skip_step": 20, "brute_force_io": 30, "device_shutdown": 25, "spoof_report": 25}
AttackName = Literal["drift", "skip_step", "brute_force_io", "device_shutdown", "spoof_report"]
TopologyName = Literal["single", "parallel"]

app = FastAPI(title="Factory response dashboard")
app.mount("/static", StaticFiles(directory=UI / "static", check_dir=False), name="static")

CSP = (
    "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; "
    "base-uri 'self'; frame-ancestors 'none'"
)


@app.middleware("http")
async def security_headers(request, call_next):
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Content-Security-Policy", CSP)
    return resp


def _viewer_headers():
    key = os.environ.get("VIEWER_KEY")
    if not key:
        tok = pathlib.Path("/certs/viewer.token")
        if tok.exists():
            try:
                key = tok.read_text(encoding="utf-8").strip()
            except OSError:
                key = None
    return {"X-Viewer-Key": key} if key else {}


_tls_cache = {"key": None, "ctx": None}


def _cached_tls_context():
    paths = (os.environ.get("TLS_CA_CERT"), os.environ.get("TLS_CLIENT_CERT"), os.environ.get("TLS_CLIENT_KEY"))
    if not paths[0]:
        return None
    mtimes = tuple(os.path.getmtime(p) if (p and os.path.exists(p)) else None for p in paths)
    cache_key = (paths, mtimes)
    if _tls_cache["key"] != cache_key:
        _tls_cache["ctx"] = tls_context()
        _tls_cache["key"] = cache_key
    return _tls_cache["ctx"]


def _tail_lines(path, last):
    """Read the last `last` non-empty lines from EOF in bounded chunks (O(last) memory for huge logs)."""
    size = path.stat().st_size
    if size == 0:
        return []
    chunk_size = 65_536
    pos = size
    chunks = []
    newlines = 0
    with path.open("rb") as f:
        while pos > 0 and newlines <= last:
            step = min(chunk_size, pos)
            pos -= step
            f.seek(pos)
            buf = f.read(step)
            newlines += buf.count(b"\n")
            chunks.append(buf)
    data = b"".join(reversed(chunks)).decode("utf-8", errors="replace")
    lines = data.splitlines()
    if pos > 0 and lines:
        lines = lines[1:]  # drop partial first line split across chunk boundary
    return lines[-last:]


def _jsonl(path, last=None):
    if not path.exists():
        return []
    rows = []
    try:
        lines = _tail_lines(path, last) if last else path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    for line in lines:
        try:
            rows.append(json.loads(line))
        except ValueError:
            pass  # a half-written line while the receiver appends, picked up on the next refresh
    return rows


@app.get("/")
def index():
    return FileResponse(UI / "index.html")


@app.get("/api/policy")
def policy():
    return {"rules": load_policy(), "composite_rules": load_composite_rules(), "settings": load_settings()}


@app.get("/api/results")
def results():
    path = REPLAY / "results.json"
    if not path.exists():
        raise HTTPException(404, "no results yet, run python -m sim.replay")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise HTTPException(503, "results file unreadable or currently updating")


@app.get("/api/run")
def run(attack: AttackName, seed: int = Query(ge=0, le=999), delay: int = Query(5, ge=0, le=999),
        topology: TopologyName = "single"):
    prefix = "" if topology == "single" else f"{topology}-"
    path = REPLAY / f"{prefix}{attack}-on-{seed}-d{delay}.jsonl"
    if not path.exists():
        raise HTTPException(404, "no such replay run")
    start = random.Random(seed).uniform(15, 45)  # same draw sim/replay.py uses for the attack start
    events = _jsonl(path)
    # Defensive slice if a legacy replay log has multiple appended runs: latest starts where sim time goes back.
    last = max((i for i in range(1, len(events)) if events[i].get("t", 0) < events[i - 1].get("t", 0)), default=0)
    return {"window": [start, start + ATTACK_LENGTH[attack]], "events": events[last:]}


@app.get("/api/log/{name}")
def log(name: str, last: int = Query(50, ge=1, le=5000)):
    if name not in LOGS:
        raise HTTPException(404, "unknown log")
    return _jsonl(LOGS[name], last)


@app.get("/api/health")
def health():
    try:
        ctx = _cached_tls_context()
        r = httpx.get(RECEIVER + "/health", timeout=1, verify=ctx) if ctx is not None else httpx.get(RECEIVER + "/health", timeout=1)
        return {"reachable": True, "mtls": ctx is not None, **r.json()}
    except (httpx.HTTPError, ValueError):
        return {"reachable": False}


@app.get("/api/approvals")
def approvals():
    try:
        ctx = _cached_tls_context()
        hdrs = _viewer_headers()
        r = (httpx.get(RECEIVER + "/approvals", headers=hdrs, timeout=1, verify=ctx)
             if ctx is not None else httpx.get(RECEIVER + "/approvals", headers=hdrs, timeout=1))
        return r.json() if r.status_code == 200 else []
    except (httpx.HTTPError, ValueError):
        return []
