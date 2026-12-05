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
import html
import ipaddress
import json
import hmac
import os
import random
import re
import secrets
import socket
import sys
import threading
import time
from pathlib import Path
from html.parser import HTMLParser
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

import requests
import urllib3
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from flask import (Flask, abort, jsonify, make_response, redirect, render_template_string,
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



# --------------------------------------------------------------------------- #
# Render-side website viewer
# --------------------------------------------------------------------------- #
_VIEWER_DOH_ENDPOINT = os.environ.get(
    "VIEWER_DOH_ENDPOINT", "https://cloudflare-dns.com/dns-query"
)
_viewer_signer = URLSafeTimedSerializer(app.secret_key, salt="csss-website-viewer")
_viewer_sessions: dict[str, dict] = {}
_viewer_sessions_lock = threading.Lock()
_viewer_dns_cache: dict[tuple[str, bool], tuple[float, list[str]]] = {}
_viewer_dns_lock = threading.Lock()


class ViewerProxyError(Exception):
    def __init__(self, message: str, status: int = 502):
        super().__init__(message)
        self.status = status


def _is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.is_global


def _resolve_viewer_host(host: str, doh: bool) -> list[str]:
    """Resolve and pin a public address, optionally using DNS-over-HTTPS."""
    key = (host.lower().rstrip("."), doh)
    now = time.monotonic()
    with _viewer_dns_lock:
        cached = _viewer_dns_cache.get(key)
        if cached and cached[0] > now:
            return list(cached[1])

    ttl = 300
    try:
        literal = ipaddress.ip_address(host)
        candidates = [str(literal)]
    except ValueError:
        candidates = []
        if doh:
            if urlsplit(_VIEWER_DOH_ENDPOINT).scheme != "https":
                raise ViewerProxyError("The configured DoH resolver must use HTTPS.", 503)
            try:
                min_ttl = 300
                for record_type in ("A", "AAAA"):
                    response = requests.get(
                        _VIEWER_DOH_ENDPOINT,
                        params={"name": host, "type": record_type},
                        headers={"accept": "application/dns-json"},
                        timeout=6,
                    )
                    response.raise_for_status()
                    payload = response.json()
                    if payload.get("Status") != 0:
                        continue
                    for answer in payload.get("Answer", []):
                        address = answer.get("data", "")
                        try:
                            ipaddress.ip_address(address)
                        except ValueError:
                            continue
                        candidates.append(address)
                        min_ttl = min(min_ttl, max(30, int(answer.get("TTL", 300))))
                ttl = min_ttl
            except (requests.RequestException, ValueError, TypeError) as exc:
                raise ViewerProxyError("Secure DNS lookup failed. Try again or turn DoH off.") from exc
        else:
            try:
                candidates = [
                    item[4][0]
                    for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
                ]
                ttl = 60
            except socket.gaierror as exc:
                raise ViewerProxyError("The website address could not be resolved.", 400) from exc

    if not candidates:
        raise ViewerProxyError("The website address has no public DNS records.", 400)
    public = list(dict.fromkeys(address for address in candidates if _is_public_ip(address)))
    if not public:
        raise ViewerProxyError("Private and internal network addresses are blocked.", 403)
    with _viewer_dns_lock:
        _viewer_dns_cache[key] = (now + ttl, public)
    return public


def _normalize_viewer_url(value: str, doh: bool, check_dns: bool = True) -> tuple[str, str]:
    if not value or any(ch.isspace() for ch in value):
        raise ValueError("Enter a valid HTTP or HTTPS website address.")
    try:
        parsed = urlsplit(value)
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Enter a valid HTTP or HTTPS website address.") from exc
    scheme = parsed.scheme.lower()
    if (scheme not in ("http", "https") or not host
            or parsed.username is not None or parsed.password is not None
            or (scheme == "https" and port not in (None, 443))
            or (scheme == "http" and port not in (None, 80))):
        raise ValueError("Enter an HTTP or HTTPS website on its standard port.")

    if os.environ.get("WEBSITE_VIEWER_ALLOWLIST_ONLY") == "1":
        allowed_domains = cs._allowlist()
        if not allowed_domains or not cs._host_allowed(host, allowed_domains):
            raise PermissionError("That website is not on this service's allowlist.")

    if check_dns:
        _resolve_viewer_host(host, doh)
    path = parsed.path or "/"
    return urlunsplit((scheme, host, path, parsed.query, "")), host


def _viewer_proxy_prefix(url: str, token: str, doh: bool) -> str:
    parsed = urlsplit(url)
    host = quote(parsed.hostname or "", safe=".-")
    return f"/api/viewer/proxy/{token}/{int(doh)}/{parsed.scheme}/{host}"


def _viewer_proxy_url(url: str, token: str, doh: bool) -> str:
    parsed = urlsplit(url)
    path = quote(parsed.path or "/", safe="/%:@!$&'()*+,;=-._~")
    result = _viewer_proxy_prefix(url, token, doh) + path
    return result + ("?" + parsed.query if parsed.query else "")


def _rewrite_css(text: str, page_url: str, token: str, doh: bool) -> str:
    def replace_url(match):
        raw = match.group(2).strip()
        if not raw or raw.startswith(("data:", "blob:", "javascript:", "#")):
            return match.group(0)
        return "url('" + _viewer_proxy_url(urljoin(page_url, raw), token, doh) + "')"
    text = re.sub(r"url\(\s*(['\"]?)(.*?)\1\s*\)", replace_url, text, flags=re.I)
    def replace_import(match):
        raw = match.group(2).strip()
        if raw.startswith(("data:", "blob:", "#")):
            return match.group(0)
        return match.group(1) + "'" + _viewer_proxy_url(urljoin(page_url, raw), token, doh) + "'"
    return re.sub(r"(@import\s+)(['\"])(.*?)\2", replace_import, text, flags=re.I)


class _ViewerHTMLRewriter(HTMLParser):
    URL_ATTRIBUTES = {"src", "href", "action", "poster", "formaction", "cite",
                      "data", "xlink:href", "background"}

    def __init__(self, page_url: str, token: str, doh: bool):
        super().__init__(convert_charrefs=False)
        self.page_url = page_url
        self.token = token
        self.doh = doh
        self.output: list[str] = []
        self.injected = False
        self.base_url = _viewer_proxy_url(urljoin(page_url, "./"), token, doh)

    def _inject(self):
        if self.injected:
            return
        self.injected = True
        self.output.append('<base href="' + html.escape(self.base_url, quote=True) + '">')
        prefix = json.dumps(_viewer_proxy_prefix(self.page_url, self.token, self.doh))
        remote = json.dumps(urlunsplit((*urlsplit(self.page_url)[:2], "/", "", "")))
        shim = """<script>(function(){const p=%s,b=%s;function u(v){try{const x=new URL(typeof v==="string"?v:v.url,b);if(x.protocol!=="http:"&&x.protocol!=="https:")return v;return p+"/"+x.protocol.slice(0,-1)+"/"+encodeURIComponent(x.hostname)+x.pathname+x.search}catch(e){return v}}const f=window.fetch;window.fetch=function(i,o){try{return f.call(this,new Request(u(i),i instanceof Request?i:undefined),o)}catch(e){return f.call(this,u(i),o)}};const x=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,v){const a=Array.prototype.slice.call(arguments);a[1]=u(v);return x.apply(this,a)}})();</script>""" % (prefix, remote)
        self.output.append(shim)

    def _rewrite_value(self, name: str, value: str) -> str:
        if name in self.URL_ATTRIBUTES:
            if value.startswith(("data:", "blob:", "javascript:", "mailto:", "tel:", "#")):
                return value
            return _viewer_proxy_url(urljoin(self.page_url, value), self.token, self.doh)
        if name == "srcset":
            if value.strip().lower().startswith("data:"):
                return value
            items = []
            for item in value.split(","):
                parts = item.strip().split()
                if parts:
                    parts[0] = _viewer_proxy_url(urljoin(self.page_url, parts[0]), self.token, self.doh)
                items.append(" ".join(parts))
            return ", ".join(items)
        if name == "style":
            return _rewrite_css(value, self.page_url, self.token, self.doh)
        return value

    def handle_starttag(self, tag, attrs):
        if tag in ("head", "body"):
            self._inject()
        rewritten = []
        for name, value in attrs:
            if name.lower() in ("integrity", "crossorigin"):
                continue
            if name.lower() == "target":
                value = "_self"
            if name.lower() == "href" and tag.lower() == "base":
                value = self.base_url
            elif value is not None:
                value = self._rewrite_value(name.lower(), value)
            rewritten.append((name, value))
        attr_text = "".join(
            " " + name if value is None else
            " " + name + '="' + html.escape(value, quote=True) + '"'
            for name, value in rewritten
        )
        self.output.append("<" + tag + attr_text + ">")

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag.lower() not in {"area", "base", "br", "col", "embed", "hr", "img",
                               "input", "link", "meta", "param", "source", "track", "wbr"}:
            self.output.append("</" + tag + ">")

    def handle_endtag(self, tag):
        self.output.append("</" + tag + ">")

    def handle_data(self, data):
        self.output.append(data)

    def handle_entityref(self, name):
        self.output.append("&" + name + ";")

    def handle_charref(self, name):
        self.output.append("&#" + name + ";")

    def handle_comment(self, data):
        self.output.append("<!--" + data + "-->")

    def handle_decl(self, decl):
        self.output.append("<!" + decl + ">")

    def get_html(self) -> str:
        if not self.injected:
            self._inject()
        return "".join(self.output)


class _PinnedDNSAdapter(requests.adapters.HTTPAdapter):
    """Connect to a resolved IP while preserving the URL host for HTTP and TLS."""
    def __init__(self, hostname: str, address: str):
        self.hostname = hostname
        self.address = address
        super().__init__(max_retries=0)

    def _pool(self, url: str):
        parsed = urlsplit(url)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if parsed.scheme == "https":
            return urllib3.HTTPSConnectionPool(
                self.address, port=port, server_hostname=self.hostname,
                assert_hostname=self.hostname,
            )
        return urllib3.HTTPConnectionPool(self.address, port=port)

    def get_connection(self, url, proxies=None):
        return self._pool(url)

    def get_connection_with_tls_context(self, request, verify, proxies=None, cert=None):
        return self._pool(request.url)

    def send(self, request, **kwargs):
        request.headers["Host"] = self.hostname
        return super().send(request, **kwargs)


def _viewer_session(token: str) -> requests.Session:
    try:
        session_id = _viewer_signer.loads(token, max_age=7200)
    except (BadSignature, SignatureExpired) as exc:
        raise ViewerProxyError("This viewer session expired. Open the site again.", 401) from exc
    now = time.time()
    with _viewer_sessions_lock:
        expired = [key for key, value in _viewer_sessions.items()
                   if now - value["created"] > 7200]
        for key in expired:
            _viewer_sessions.pop(key)["session"].close()
        if session_id not in _viewer_sessions:
            client = requests.Session()
            client.trust_env = False
            _viewer_sessions[session_id] = {"created": now, "session": client}
        return _viewer_sessions[session_id]["session"]


def _rewrite_proxy_html(body: bytes, content_type: str, url: str,
                        token: str, doh: bool) -> bytes:
    charset_match = re.search(r"charset=([\w.-]+)", content_type, flags=re.I)
    charset = charset_match.group(1) if charset_match else "utf-8"
    try:
        source = body.decode(charset, errors="replace")
    except LookupError:
        source = body.decode("utf-8", errors="replace")
    parser = _ViewerHTMLRewriter(url, token, doh)
    parser.feed(source)
    parser.close()
    return parser.get_html().encode("utf-8")


@app.post("/api/viewer/validate")
@require_auth
def api_viewer_validate():
    """Validate a viewer URL and create a short-lived, authenticated proxy session."""
    data = request.get_json(force=True, silent=True) or {}
    raw_url = (data.get("url") or "").strip()
    doh = data.get("doh") is True
    try:
        url, host = _normalize_viewer_url(raw_url, doh, check_dns=True)
    except PermissionError as exc:
        return jsonify(error=str(exc)), 403
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    except ViewerProxyError as exc:
        return jsonify(error=str(exc)), exc.status

    token = _viewer_signer.dumps(secrets.token_urlsafe(18))
    return jsonify(url=url, host=host, proxy_url=_viewer_proxy_url(url, token, doh))


@app.route("/api/viewer/proxy/<token>/<int:doh>/<scheme>/<host>/",
           defaults={"subpath": ""}, methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
@app.route("/api/viewer/proxy/<token>/<int:doh>/<scheme>/<host>/<path:subpath>",
           methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
def api_viewer_proxy(token, doh, scheme, host, subpath):
    if doh not in (0, 1):
        abort(404)
    if request.method == "OPTIONS":
        response = make_response("", 204)
        response.headers["Access-Control-Allow-Origin"] = "null"
        response.headers["Access-Control-Allow-Methods"] = "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = request.headers.get(
            "Access-Control-Request-Headers", "Content-Type"
        )
        response.headers["Access-Control-Max-Age"] = "600"
        return response
    if request.content_length and request.content_length > 5 * 1024 * 1024:
        return jsonify(error="Viewer request body is too large."), 413

    path = "/" + subpath
    target_url = urlunsplit((scheme, host, path, request.query_string.decode("latin-1"), ""))
    method = request.method.upper()
    body = request.get_data(cache=False) if method not in ("GET", "HEAD") else None
    headers = {"User-Agent": "CSSS-Website-Viewer/1.0"}
    for name in ("Accept", "Accept-Language", "Content-Type", "Range",
                 "If-None-Match", "If-Modified-Since"):
        if request.headers.get(name):
            headers[name] = request.headers[name]

    try:
        upstream_session = _viewer_session(token)
        current = target_url
        upstream = None
        for redirect_count in range(6):
            current, current_host = _normalize_viewer_url(current, bool(doh), check_dns=False)
            addresses = _resolve_viewer_host(current_host, bool(doh))
            last_error = None
            for address in addresses:
                adapter = _PinnedDNSAdapter(current_host, address)
                upstream_session.mount("https://", adapter)
                upstream_session.mount("http://", adapter)
                try:
                    upstream = upstream_session.request(
                        method, current, headers=headers, data=body,
                        timeout=(6, 20), allow_redirects=False,
                    )
                    last_error = None
                    break
                except requests.RequestException as exc:
                    last_error = exc
            if last_error:
                raise ViewerProxyError("The website could not be reached.", 502) from last_error
            if upstream.status_code not in (301, 302, 303, 307, 308):
                break
            location = upstream.headers.get("Location")
            if not location:
                break
            next_url = urljoin(current, location)
            upstream.close()
            if upstream.status_code in (301, 302, 303) and method not in ("GET", "HEAD"):
                method, body = "GET", None
            current = next_url
        else:
            raise ViewerProxyError("The website redirected too many times.", 502)

        if upstream is None:
            raise ViewerProxyError("The website could not be reached.", 502)
        content_type = upstream.headers.get("Content-Type", "application/octet-stream")
        response_body = upstream.content
        if "text/html" in content_type.lower():
            response_body = _rewrite_proxy_html(response_body, content_type, current, token, bool(doh))
        elif "text/css" in content_type.lower():
            response_body = _rewrite_css(response_body.decode("utf-8", errors="replace"),
                                         current, token, bool(doh)).encode("utf-8")

        response = make_response(response_body, upstream.status_code)
        response.headers["Access-Control-Allow-Origin"] = "null"
        response.headers["Cache-Control"] = "private, no-store"
        for name in ("Content-Type", "Content-Range", "Accept-Ranges", "ETag",
                     "Last-Modified", "Content-Disposition"):
            value = upstream.headers.get(name)
            if value:
                response.headers[name] = value
        return response
    except PermissionError as exc:
        response = jsonify(error=str(exc))
        response.status_code = 403
        response.headers["Access-Control-Allow-Origin"] = "null"
        return response
    except ValueError as exc:
        response = jsonify(error=str(exc))
        response.status_code = 400
        response.headers["Access-Control-Allow-Origin"] = "null"
        return response
    except ViewerProxyError as exc:
        response = jsonify(error=str(exc))
        response.status_code = exc.status
        response.headers["Access-Control-Allow-Origin"] = "null"
        response.headers["Cache-Control"] = "no-store"
        return response
    except requests.RequestException:
        response = jsonify(error="The website could not be reached.")
        response.status_code = 502
        response.headers["Access-Control-Allow-Origin"] = "null"
        return response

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
