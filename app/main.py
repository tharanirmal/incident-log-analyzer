"""The web server: serves the page and the /api/analyze endpoint.

Run locally:  .venv/bin/uvicorn app.main:app --reload
"""
from __future__ import annotations

import logging
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Deque, Dict, Optional

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from starlette.concurrency import run_in_threadpool

from . import config
from .condense import condense
from .llm import analyze

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("app")

STATIC = Path(__file__).resolve().parent.parent / "static"
MAX_INPUT_BYTES = 5 * 1024 * 1024        # 5 MB: bigger uploads are refused
RATE_LIMIT = 10                          # analyses per visitor ...
RATE_WINDOW_SECONDS = 60                 # ... per minute (each one costs AI money)

app = FastAPI(title="Incident log analyzer", docs_url=None, redoc_url=None)
_recent: Dict[str, Deque[float]] = defaultdict(deque)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    # The page loads nothing from other sites and cannot be framed.
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; "
        "img-src 'self' data:; frame-ancestors 'none'")
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _client_ip(request: Request) -> str:
    # Hosting sites put the real visitor address first in X-Forwarded-For.
    forwarded = request.headers.get("x-forwarded-for", "")
    return forwarded.split(",")[0].strip() or (request.client.host if request.client else "?")


def _check_rate_limit(ip: str) -> None:
    now = time.monotonic()
    hits = _recent[ip]
    while hits and now - hits[0] > RATE_WINDOW_SECONDS:
        hits.popleft()
    if len(hits) >= RATE_LIMIT:
        raise HTTPException(429, "Too many analyses. Wait a minute and try again.")
    hits.append(now)


@app.get("/")
def page():
    return FileResponse(STATIC / "index.html")


@app.get("/app.js")
def script():
    return FileResponse(STATIC / "app.js", media_type="text/javascript")


@app.get("/healthz")
def health():
    return {"ok": True}


@app.post("/api/analyze")
async def analyze_logs(request: Request,
                       text: str = Form(""),
                       file: Optional[UploadFile] = File(None)):
    _check_rate_limit(_client_ip(request))

    if file is not None and file.filename:
        raw = await file.read(MAX_INPUT_BYTES + 1)
        if len(raw) > MAX_INPUT_BYTES:
            raise HTTPException(413, "File is larger than 5 MB.")
        text = raw.decode("utf-8", errors="replace")
    if len(text.encode("utf-8", errors="replace")) > MAX_INPUT_BYTES:
        raise HTTPException(413, "Pasted text is larger than 5 MB.")
    if not text.strip():
        raise HTTPException(400, "Paste some logs or choose a file.")

    # Both steps are slow, blocking work, so they run off the main loop.
    summary = await run_in_threadpool(condense, text)
    ai = await run_in_threadpool(analyze, summary)
    # Nothing is stored: the logs exist only for the length of this request.
    return JSONResponse({"summary": summary, "ai": ai,
                         "provider": config.LLM_PROVIDER})
