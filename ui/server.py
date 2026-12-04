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


def _jsonl(path, last=None):
    if not path.exists():
        return []
    rows = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    for line in lines[-last if last else 0:]:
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
        ctx = tls_context()
        r = httpx.get(RECEIVER + "/health", timeout=1, verify=ctx) if ctx is not None else httpx.get(RECEIVER + "/health", timeout=1)
        return {"reachable": True, "mtls": ctx is not None, **r.json()}
    except (httpx.HTTPError, ValueError):
        return {"reachable": False}


@app.get("/api/approvals")
def approvals():
    try:
        ctx = tls_context()
        hdrs = _viewer_headers()
        r = (httpx.get(RECEIVER + "/approvals", headers=hdrs, timeout=1, verify=ctx)
             if ctx is not None else httpx.get(RECEIVER + "/approvals", headers=hdrs, timeout=1))
        return r.json() if r.status_code == 200 else []
    except (httpx.HTTPError, ValueError):
        return []
