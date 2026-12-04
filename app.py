#!/usr/bin/env python3
"""
app.py - Web admin panel for the Content Synchronization Service.

The sync work runs HERE, server-side, reusing content_sync.py. It cannot run
in the browser: browsers block cross-site fetches (CORS), forbid setting the
User-Agent header, cannot disable TLS verification, and cannot write to local
folders. So this Flask app is the engine, and admin.html is just the control
surface that drives it over same-origin JSON endpoints.

Run:
    pip install flask
    python3 app.py
    # then open http://127.0.0.1:8000
"""

from __future__ import annotations

import random
import threading
import time
from pathlib import Path

import requests
from flask import Flask, jsonify, request, send_from_directory

import content_sync as cs

app = Flask(__name__)
HERE = Path(__file__).resolve().parent

# --------------------------------------------------------------------------- #
# Job state (single run at a time; this is a local admin tool)
# --------------------------------------------------------------------------- #
_lock = threading.Lock()
_job = {
    "running": False,
    "stop": False,
    "total": 0,
    "done": 0,
    "started": None,
    "log": [],  # [{url, status, bytes, error?}]
}


def run_sync(urls: list[str], cfg: dict) -> None:
    session = cs.build_session(
        user_agent=cfg["user_agent"],
        retries=cfg["retries"],
        backoff=cfg["backoff"],
        verify_tls=not cfg["insecure"],
    )
    if cfg["insecure"]:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    for i, url in enumerate(urls):
        with _lock:
            if _job["stop"]:
                break
        if i:
            time.sleep(random.uniform(cfg["delay_min"], cfg["delay_max"]))
        if cfg["rotate_user_agent"]:
            session.headers["User-Agent"] = random.choice(cs.USER_AGENT_POOL)

        entry = {"url": url}
        try:
            if not cfg["ignore_robots"] and not cs.robots_allows(
                session, url, cfg["user_agent"]
            ):
                entry.update(status="SKIPPED_ROBOTS", bytes=0)
            else:
                pw = cfg["passphrase"]
                if cs.is_file_link(url):
                    status, size = cs.download_file(session, url, cfg["timeout"], pw)
                    entry["kind"] = "asset"
                else:
                    status, size = cs.fetch_page(session, url, cfg["timeout"], pw)
                    entry["kind"] = "page"
                entry.update(status=status, bytes=size)
        except requests.RequestException as exc:
            entry.update(status="ERROR", bytes=0, error=exc.__class__.__name__)

        label = "[url hidden]" if cfg["no_url_log"] else url
        with open(cs.LOG_FILE, "a", encoding="utf-8") as fh:
            fh.write(
                f"{time.strftime('%Y-%m-%d %H:%M:%S')}\t{label}\t"
                f"status={entry['status']}\tbytes={entry['bytes']}\n"
            )
        with _lock:
            _job["log"].append(entry)
            _job["done"] = i + 1

    with _lock:
        _job["running"] = False
        _job["stop"] = False


# --------------------------------------------------------------------------- #
# Routes
# --------------------------------------------------------------------------- #
@app.get("/")
def index():
    # Prefer the packed/obfuscated build when present; fall back to source.
    page = "admin.min.html" if (HERE / "admin.min.html").exists() else "admin.html"
    return send_from_directory(HERE, page)


@app.post("/api/sync")
def api_sync():
    with _lock:
        if _job["running"]:
            return jsonify(error="A sync is already running."), 409

    data = request.get_json(force=True, silent=True) or {}
    raw = data.get("urls", "")
    urls, seen = [], set()
    for line in raw.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and line not in seen:
            seen.add(line)
            urls.append(line)
    if not urls:
        return jsonify(error="No URLs provided."), 400

    def num(key, default, cast):
        try:
            return cast(data.get(key, default))
        except (TypeError, ValueError):
            return default

    encrypt = bool(data.get("encrypt"))
    passphrase = (data.get("passphrase") or "")
    if encrypt and not passphrase:
        return jsonify(error="Encryption is on but no passphrase was provided."), 400

    cfg = {
        "user_agent": (data.get("user_agent") or "").strip() or cs.DEFAULT_USER_AGENT,
        "rotate_user_agent": bool(data.get("rotate_user_agent")),
        "ignore_robots": bool(data.get("ignore_robots")),
        "insecure": bool(data.get("insecure")),
        "passphrase": passphrase if encrypt else None,
        "no_url_log": bool(data.get("no_url_log")),
        "retries": max(0, num("retries", 3, int)),
        "backoff": max(0.0, num("backoff", 1.0, float)),
        "delay_min": max(0.0, num("delay_min", 1.0, float)),
        "delay_max": max(0.0, num("delay_max", 3.0, float)),
        "timeout": max(1, num("timeout", 20, int)),
    }
    if cfg["delay_max"] < cfg["delay_min"]:
        cfg["delay_max"] = cfg["delay_min"]

    with _lock:
        _job.update(
            running=True, stop=False, total=len(urls), done=0,
            started=time.time(), log=[],
        )
    threading.Thread(target=run_sync, args=(urls, cfg), daemon=True).start()
    return jsonify(ok=True, total=len(urls))


@app.get("/api/status")
def api_status():
    with _lock:
        snap = {k: v for k, v in _job.items()}
        snap["log"] = list(_job["log"])
    return jsonify(snap)


@app.post("/api/stop")
def api_stop():
    with _lock:
        if _job["running"]:
            _job["stop"] = True
    return jsonify(ok=True)


@app.get("/api/files")
def api_files():
    def listing(d: Path):
        if not d.exists():
            return []
        return [
            {"name": f.name, "bytes": f.stat().st_size}
            for f in sorted(d.iterdir())
            if f.is_file()
        ]
    return jsonify(assets=listing(cs.ASSET_DIR), pages=listing(cs.PAGE_DIR))


if __name__ == "__main__":
    print("Content Sync admin panel -> http://127.0.0.1:8000")
    app.run(host="127.0.0.1", port=8000, debug=False)
