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

import functools
import hmac
import os
import random
import secrets
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import requests
from flask import (Flask, abort, jsonify, redirect, render_template_string,
                   request, send_from_directory, session)

import content_sync as cs

app = Flask(__name__)
HERE = Path(__file__).resolve().parent


# --------------------------------------------------------------------------- #
# Minimal .env loader (no dependency) + authentication
# --------------------------------------------------------------------------- #
def _load_dotenv(path: str = ".env") -> None:
    p = Path(path)
    if not p.exists():
        return
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        os.environ.setdefault(key.strip(), val.strip())


_load_dotenv()
# Secret used to sign the login session cookie. Random per start unless pinned
# (a new value just means everyone re-enters the code after a restart).
app.secret_key = os.environ.get("PANEL_SECRET_KEY") or secrets.token_hex(32)
# The access code is read from the environment, never hardcoded (this is public
# source). Set PANEL_ACCESS_CODE in your shell or a local .env file.
ACCESS_CODE = os.environ.get("PANEL_ACCESS_CODE")


def require_auth(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("authed"):
            if request.path.startswith("/api/"):
                return jsonify(error="Not authenticated."), 401
            return redirect("/login")
        return fn(*args, **kwargs)
    return wrapper


LOGIN_HTML = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Content Sync · Sign in</title><style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;
 font:14px/1.55 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
 -webkit-font-smoothing:antialiased;color:#eceff5;
 background:radial-gradient(1000px 560px at 85% -10%,rgba(99,130,255,.14),transparent 58%),
   radial-gradient(760px 520px at -5% 0%,rgba(120,110,255,.07),transparent 55%),#080a10}
.card{width:340px;background:linear-gradient(180deg,rgba(255,255,255,.03),transparent),#14171f;
 border:1px solid rgba(255,255,255,.1);border-radius:20px;padding:30px;
 box-shadow:0 40px 80px -34px rgba(0,0,0,.85)}
.logo{width:46px;height:46px;border-radius:14px;display:grid;place-items:center;margin-bottom:18px;
 background:linear-gradient(140deg,#93acff,#5a73ea);
 box-shadow:0 12px 28px -10px rgba(99,130,255,.65),inset 0 1px 0 rgba(255,255,255,.35)}
.logo svg{width:23px;height:23px}
h1{font-size:18px;font-weight:640;letter-spacing:-.015em;margin:0 0 4px}
p{color:#6a7385;font-size:12.5px;margin:0 0 20px}
label{display:block;font-size:12px;color:#99a2b4;margin:0 0 7px;font-weight:500}
input{width:100%;background:#0a0d13;border:1px solid rgba(255,255,255,.07);
 color:#eceff5;border-radius:11px;padding:12px 13px;font:inherit;outline:none;transition:.15s}
input::placeholder{color:#55607a}
input:focus{border-color:#7593ff;background:#0b0f17;box-shadow:0 0 0 3.5px rgba(117,147,255,.16)}
button{width:100%;margin-top:16px;border:none;border-radius:11px;padding:12px;cursor:pointer;
 font:inherit;font-weight:600;color:#0a0e18;
 background:linear-gradient(135deg,#aec1ff,#6d8cff);
 box-shadow:0 12px 26px -12px rgba(109,140,255,.75),inset 0 1px 0 rgba(255,255,255,.45);
 transition:filter .15s}
button:hover{filter:brightness(1.05)}
.err{color:#ff6d6d;font-size:12.5px;margin-top:13px;min-height:16px}
</style></head><body>
<form class="card" method="post" action="/login">
<div class="logo"><svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M4 8h12l-3-3"/><path d="M20 16H8l3 3"/></svg></div>
<h1>Content Synchronization</h1>
<p>Enter your access code to open the panel.</p>
<label for="code">Access code</label>
<input type="password" id="code" name="code" autofocus autocomplete="off" placeholder="••••••••"/>
<button type="submit">Sign in</button>
<div class="err">{{ error }}</div>
</form></body></html>"""


@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        code = request.form.get("code", "")
        if ACCESS_CODE and hmac.compare_digest(code, ACCESS_CODE):
            session["authed"] = True
            return redirect("/")
        error = "Incorrect access code."
    return render_template_string(LOGIN_HTML, error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")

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
            ok, reason = cs.is_url_fetchable(url)
            if not ok:
                entry.update(status="BLOCKED", bytes=0, error=reason)
            elif not cfg["ignore_robots"] and not cs.robots_allows(
                session, url, cfg["user_agent"], cfg["timeout"]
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
        except Exception as exc:
            # Surface the real reason (SSL, timeout, connection, etc.) instead of
            # a bare class name, and never let one bad URL kill the whole run.
            detail = str(exc).strip() or exc.__class__.__name__
            entry.update(status="ERROR", bytes=0,
                         error=f"{exc.__class__.__name__}: {detail}"[:240])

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
@require_auth
def index():
    # Serve the readable source so the current UI remains in sync with the viewer.
    return send_from_directory(HERE, "admin.html")


@app.post("/api/viewer/validate")
@require_auth
def api_viewer_validate():
    """Validate a browser start URL against the viewer network policy."""
    data = request.get_json(force=True, silent=True) or {}
    raw_url = (data.get("url") or "").strip()
    if not raw_url or any(ch.isspace() for ch in raw_url):
        return jsonify(error="Enter a valid HTTP or HTTPS website address."), 400

    try:
        parsed = urlsplit(raw_url)
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
    except ValueError:
        return jsonify(error="Enter a valid HTTP or HTTPS website address."), 400

    scheme = parsed.scheme.lower()
    if (scheme not in ("http", "https") or not host
            or parsed.username is not None or parsed.password is not None
            or (scheme == "https" and port not in (None, 443))
            or (scheme == "http" and port not in (None, 80))):
        return jsonify(error="Enter an HTTP or HTTPS website on its standard port."), 400

    # Keep viewer policy separate from the sync crawler's allowlist. This can
    # be turned back on later without changing the employee-facing interface.
    if os.environ.get("WEBSITE_VIEWER_ALLOWLIST_ONLY") == "1":
        allowed_domains = cs._allowlist()
        if not allowed_domains or not cs._host_allowed(host, allowed_domains):
            return jsonify(error="That website is not on this service's allowlist."), 403

    if cs._resolves_to_internal(host):
        return jsonify(error="Private and internal network addresses are blocked."), 403

    safe_url = urlunsplit((scheme, host, parsed.path or "/", parsed.query, ""))
    return jsonify(url=safe_url, host=host)


@app.post("/api/sync")
@require_auth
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

    # In hosted mode, the evasion-oriented toggles have no legitimate purpose and
    # are a liability, so they are forced off regardless of what the client sent.
    if os.environ.get("HOSTED") == "1":
        cfg["insecure"] = False
        cfg["rotate_user_agent"] = False
        cfg["ignore_robots"] = False

    with _lock:
        _job.update(
            running=True, stop=False, total=len(urls), done=0,
            started=time.time(), log=[],
        )
    threading.Thread(target=run_sync, args=(urls, cfg), daemon=True).start()
    return jsonify(ok=True, total=len(urls))


@app.get("/api/status")
@require_auth
def api_status():
    with _lock:
        snap = {k: v for k, v in _job.items()}
        snap["log"] = list(_job["log"])
    return jsonify(snap)


@app.post("/api/stop")
@require_auth
def api_stop():
    with _lock:
        if _job["running"]:
            _job["stop"] = True
    return jsonify(ok=True)


@app.get("/api/files")
@require_auth
def api_files():
    def listing(d: Path):
        if not d.exists():
            return []
        return [
            {"name": f.name, "bytes": f.stat().st_size,
             "enc": f.name.endswith(".enc")}
            for f in sorted(d.iterdir())
            if f.is_file()
        ]
    return jsonify(assets=listing(cs.ASSET_DIR), pages=listing(cs.PAGE_DIR))


@app.get("/view/pages/<path:name>")
@require_auth
def view_page(name):
    """Open an archived page in the browser (rendered). Encrypted files can't be
    viewed in place — they come down as a download instead."""
    if name.endswith(".enc"):
        return send_from_directory(cs.PAGE_DIR, name, as_attachment=True)
    return send_from_directory(cs.PAGE_DIR, name)


@app.get("/dl/<kind>/<path:name>")
@require_auth
def download_archived(kind, name):
    """Download an archived asset or page."""
    d = {"assets": cs.ASSET_DIR, "pages": cs.PAGE_DIR}.get(kind)
    if d is None:
        abort(404)
    return send_from_directory(d, name, as_attachment=True)


if __name__ == "__main__":
    if not ACCESS_CODE:
        print(
            "ERROR: PANEL_ACCESS_CODE is not set, so the panel would be unprotected.\n"
            "Set it before starting, e.g.:\n"
            "    echo 'PANEL_ACCESS_CODE=your-code-here' > .env\n"
            "    python3 app.py",
            file=sys.stderr,
        )
        raise SystemExit(1)
    if os.environ.get("HOSTED") == "1" and not os.environ.get("FETCH_ALLOWLIST", "").strip():
        print(
            "ERROR: HOSTED=1 but FETCH_ALLOWLIST is empty.\n"
            "A hosted instance must be restricted to your own domains. Set, e.g.:\n"
            "    FETCH_ALLOWLIST=docs.example.com,help.example.com\n"
            "Refusing to start an unrestricted fetch service.",
            file=sys.stderr,
        )
        raise SystemExit(1)
    # Bind host: 127.0.0.1 for a direct run. In Docker set PANEL_HOST=0.0.0.0
    # and publish the port only to the host's loopback (-p 127.0.0.1:8000:8000),
    # so the panel stays reachable only from the host machine, never the LAN.
    host = os.environ.get("PANEL_HOST", "127.0.0.1")
    print("Content Sync admin panel -> http://127.0.0.1:8000  (login required)")
    app.run(host=host, port=8000, debug=False)
