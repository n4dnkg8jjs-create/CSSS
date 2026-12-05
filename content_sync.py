#!/usr/bin/env python3
"""
content_sync.py - Content Synchronization Service

Fetches a list of URLs. Each URL is handled as one of:
  * a direct file link (.pdf, .jpg, .png, .zip, ...) -> streamed into ./assets/
  * a webpage                                        -> HTML saved into ./pages/

Resilience
  * automatic retries with exponential backoff on transient network failures
  * configurable, polite rate limiting between requests

Good-citizen defaults
  * honest, identifying User-Agent. Override with --user-agent if a target
    legitimately requires a browser string to serve content.
  * respects robots.txt (disable with --ignore-robots if you have authorization
    to do so for the sites in your list).
  * TLS certificate verification stays ON. --insecure disables it for a known
    internal-cert case, and warns loudly when used.

Usage
  python content_sync.py https://example.com https://example.com/report.pdf
  python content_sync.py --url-file urls.txt --delay-min 1.0 --delay-max 3.0
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import ipaddress
import logging
import os
import random
import socket
import sys
import time
from pathlib import Path
from urllib.parse import urlparse, unquote
from urllib.robotparser import RobotFileParser

import requests
from requests.adapters import HTTPAdapter

try:
    from urllib3.util.retry import Retry
except ImportError:  # pragma: no cover - very old urllib3 layout
    from requests.packages.urllib3.util.retry import Retry


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #

FILE_EXTENSIONS = {
    ".pdf", ".zip", ".gz", ".tar", ".7z", ".rar",
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".bmp", ".ico",
    ".mp3", ".mp4", ".mov", ".avi",
    ".csv", ".json", ".xml", ".txt", ".doc", ".docx", ".xls", ".xlsx",
}

DEFAULT_USER_AGENT = (
    "ContentSyncService/1.0 (+automated content archival; contact your admin)"
)

# Pool used only when --rotate-user-agent is passed. One is chosen at random
# per request. Useful when a site serves different markup to different clients
# (e.g. mobile vs desktop) and you want representative snapshots.
USER_AGENT_POOL = [
    # Chrome (desktop)
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    # Firefox (desktop)
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) "
    "Gecko/20100101 Firefox/121.0",
    # Safari (macOS)
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.1 Safari/605.1.15",
    # Edge (desktop)
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0",
    # Chrome (mobile)
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
]

ASSET_DIR = Path("assets")
PAGE_DIR = Path("pages")
LOG_FILE = "sync_log.txt"

CHUNK_SIZE = 8192
DEFAULT_TIMEOUT = 20  # seconds, per request attempt


# --------------------------------------------------------------------------- #
# Hosted-mode safety: domain allowlist + SSRF (internal address) protection.
#
# These apply ONLY when the environment variable HOSTED=1 (set by the deploy
# config). Run locally, the tool is unrestricted. In hosted mode, fetching is
# DENY-BY-DEFAULT: with no FETCH_ALLOWLIST the app fetches nothing at all (and
# app.py refuses to start). To use it hosted, set your OWN domains, e.g.:
#
#     FETCH_ALLOWLIST=docs.example.com,help.example.com
#
# You configure this in the host's dashboard; it never needs to live in the code.
# --------------------------------------------------------------------------- #
def _hosted_mode() -> bool:
    return os.environ.get("HOSTED") == "1"


def _allowlist() -> list[str]:
    raw = os.environ.get("FETCH_ALLOWLIST", "")
    return [d.strip().lower() for d in raw.split(",") if d.strip()]


def _host_allowed(host: str, allowlist: list[str]) -> bool:
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in allowlist)


def _resolves_to_internal(host: str) -> bool:
    """True if the host resolves to a private/loopback/link-local/reserved IP.
    Blocks SSRF to internal services and to cloud metadata (169.254.169.254)."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return True  # cannot resolve -> treat as unsafe
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
            return True
    return False


def is_url_fetchable(url: str) -> tuple[bool, str]:
    """Return (allowed, reason). Unrestricted unless HOSTED=1, in which case the
    URL must match FETCH_ALLOWLIST and must not resolve to an internal address."""
    if not _hosted_mode():
        return True, ""
    host = urlparse(url).hostname or ""
    allowlist = _allowlist()
    if not allowlist:
        return False, "no allowlist configured"
    if not _host_allowed(host, allowlist):
        return False, "domain not in allowlist"
    if _resolves_to_internal(host):
        return False, "blocked internal address"
    return True, ""


# --------------------------------------------------------------------------- #
# HTTP session
# --------------------------------------------------------------------------- #

def build_session(
    user_agent: str,
    retries: int = 3,
    backoff: float = 1.0,
    verify_tls: bool = True,
) -> requests.Session:
    """Create a requests.Session with transparent retry + exponential backoff.

    backoff_factor=1.0 yields 0s for the first retry, then about 2s, 4s, ...
    """
    session = requests.Session()
    session.headers.update({"User-Agent": user_agent})
    session.verify = verify_tls

    retry = Retry(
        total=retries,
        connect=retries,
        read=retries,
        status=retries,
        backoff_factor=backoff,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=frozenset(["GET", "HEAD"]),
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


# --------------------------------------------------------------------------- #
# URL handling
# --------------------------------------------------------------------------- #

def is_file_link(url: str) -> bool:
    """True if the URL path ends in a known downloadable file extension."""
    ext = Path(unquote(urlparse(url).path)).suffix.lower()
    return ext in FILE_EXTENSIONS


def _short_hash(url: str) -> str:
    return hashlib.sha1(url.encode("utf-8")).hexdigest()[:10]


def asset_name(url: str) -> str:
    """Build a collision-resistant filename for a downloaded asset."""
    name = Path(unquote(urlparse(url).path)).name or "asset"
    return f"{_short_hash(url)}_{name}"


def page_name(url: str) -> str:
    """Build a readable .html filename for a saved page."""
    parsed = urlparse(url)
    stem = (parsed.netloc + parsed.path).strip("/").replace("/", "_")
    stem = "".join(c if c.isalnum() or c in "._-" else "_" for c in stem) or "page"
    return f"{stem[:80]}_{_short_hash(url)}.html"


# --------------------------------------------------------------------------- #
# robots.txt (cached per host)
# --------------------------------------------------------------------------- #

_robots_cache: dict[str, RobotFileParser | None] = {}


def robots_allows(
    session: requests.Session, url: str, user_agent: str, timeout: int = 10
) -> bool:
    parsed = urlparse(url)
    host = f"{parsed.scheme}://{parsed.netloc}"

    if host not in _robots_cache:
        rp: RobotFileParser | None = RobotFileParser()
        try:
            resp = session.get(f"{host}/robots.txt", timeout=timeout)
            if resp.status_code >= 400 or not resp.text.strip():
                rp = None  # no usable robots.txt -> treat as allowed
            else:
                rp.parse(resp.text.splitlines())
        except requests.RequestException:
            rp = None  # cannot fetch robots.txt -> do not block on it
        _robots_cache[host] = rp

    rp = _robots_cache[host]
    return True if rp is None else rp.can_fetch(user_agent, url)


# --------------------------------------------------------------------------- #
# Fetchers
# --------------------------------------------------------------------------- #

def _secure_dir(d: Path) -> None:
    """Create a directory readable only by the owner (0700)."""
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass  # non-POSIX filesystem


def _write_output(path: Path, data: bytes, passphrase: str | None) -> Path:
    """Write data to path, encrypting at rest if a passphrase is given.

    Owner-only file permissions (0600) are applied either way.
    """
    if passphrase:
        import secure_store
        path = path.with_name(path.name + ".enc")
        data = secure_store.encrypt_bytes(data, passphrase)
    path.write_bytes(data)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def download_file(session, url: str, timeout: int,
                  passphrase: str | None = None) -> tuple[object, int]:
    """Download a file into ASSET_DIR. Returns (status_code, original_bytes)."""
    size = 0
    with session.get(url, stream=True, timeout=timeout) as resp:
        if resp.ok:
            _secure_dir(ASSET_DIR)
            buf = bytearray()
            for chunk in resp.iter_content(chunk_size=CHUNK_SIZE):
                if chunk:
                    buf += chunk
            size = len(buf)
            _write_output(ASSET_DIR / asset_name(url), bytes(buf), passphrase)
        return resp.status_code, size


def fetch_page(session, url: str, timeout: int,
               passphrase: str | None = None) -> tuple[object, int]:
    """Fetch HTML into PAGE_DIR. Returns (status_code, original_bytes)."""
    resp = session.get(url, timeout=timeout)
    size = 0
    if resp.ok:
        _secure_dir(PAGE_DIR)
        data = resp.content
        size = len(data)
        _write_output(PAGE_DIR / page_name(url), data, passphrase)
    return resp.status_code, size


# --------------------------------------------------------------------------- #
# Logging  (URL, status code, file size only)
# --------------------------------------------------------------------------- #

def setup_logger() -> logging.Logger:
    logger = logging.getLogger("content_sync")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()

    file_handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
    file_handler.setFormatter(logging.Formatter("%(asctime)s\t%(message)s"))
    logger.addHandler(file_handler)

    console = logging.StreamHandler()
    console.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(console)
    return logger


# --------------------------------------------------------------------------- #
# Input collection
# --------------------------------------------------------------------------- #

def collect_urls(args) -> list[str]:
    urls: list[str] = list(args.urls)
    if args.url_file:
        for line in Path(args.url_file).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                urls.append(line)
    # de-duplicate, preserve order
    seen, ordered = set(), []
    for u in urls:
        if u not in seen:
            seen.add(u)
            ordered.append(u)
    return ordered


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #

def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Content Synchronization Service")
    p.add_argument("urls", nargs="*", help="URLs to synchronize")
    p.add_argument("--url-file", help="File with one URL per line")
    p.add_argument("--user-agent", default=DEFAULT_USER_AGENT,
                   help="User-Agent header to send")
    p.add_argument("--rotate-user-agent", action="store_true",
                   help="Pick a random browser User-Agent from the pool per request")
    p.add_argument("--retries", type=int, default=3,
                   help="Max retries per request (default: 3)")
    p.add_argument("--backoff", type=float, default=1.0,
                   help="Exponential backoff factor (first retry is immediate; default factor: 1.0)")
    p.add_argument("--delay-min", type=float, default=1.0,
                   help="Minimum delay between requests, seconds (default: 1.0)")
    p.add_argument("--delay-max", type=float, default=3.0,
                   help="Maximum delay between requests, seconds (default: 3.0)")
    p.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT,
                   help="Per-request timeout, seconds (default: 20)")
    p.add_argument("--ignore-robots", action="store_true",
                   help="Do not consult robots.txt (use only when authorized)")
    p.add_argument("--insecure", action="store_true",
                   help="Disable TLS verification (unsafe; for known internal certs only)")
    p.add_argument("--encrypt", action="store_true",
                   help="Encrypt downloaded files at rest (AES-256-GCM). "
                        "Passphrase from $CONTENT_SYNC_PASSPHRASE or prompt. "
                        "Recover later with decrypt.py.")
    p.add_argument("--no-url-log", action="store_true",
                   help="Do not write URLs to sync_log.txt (status/size only)")
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    logger = setup_logger()

    urls = collect_urls(args)
    if not urls:
        logger.info("No URLs provided. Pass URLs as arguments or via --url-file.")
        return 1

    if args.insecure:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        print(
            "WARNING: TLS certificate verification is DISABLED (--insecure). "
            "Traffic can be intercepted. Use this only for a trusted internal "
            "endpoint whose certificate you cannot otherwise validate.",
            file=sys.stderr,
        )

    passphrase = None
    if args.encrypt:
        passphrase = os.environ.get("CONTENT_SYNC_PASSPHRASE") or getpass.getpass(
            "Encryption passphrase: "
        )
        if not passphrase:
            print("ERROR: --encrypt set but no passphrase provided.", file=sys.stderr)
            return 2
        print(
            "Encryption ON: output is AES-256-GCM. Keep your passphrase safe - "
            "lost passphrase means unrecoverable files.",
            file=sys.stderr,
        )

    session = build_session(
        user_agent=args.user_agent,
        retries=args.retries,
        backoff=args.backoff,
        verify_tls=not args.insecure,
    )

    for i, url in enumerate(urls):
        if i:  # polite rate limiting between requests
            time.sleep(random.uniform(args.delay_min, args.delay_max))

        if args.rotate_user_agent:
            session.headers["User-Agent"] = random.choice(USER_AGENT_POOL)

        if not args.ignore_robots and not robots_allows(session, url, args.user_agent, args.timeout):
            logger.info(f"{url}\tstatus=SKIPPED_ROBOTS\tbytes=0")
            continue

        label = "[url hidden]" if args.no_url_log else url
        ok, reason = is_url_fetchable(url)
        if not ok:
            logger.info(f"{label}\tstatus=BLOCKED\tbytes=0\t({reason})")
            continue
        try:
            if is_file_link(url):
                status, size = download_file(session, url, args.timeout, passphrase)
            else:
                status, size = fetch_page(session, url, args.timeout, passphrase)
            logger.info(f"{label}\tstatus={status}\tbytes={size}")
        except requests.RequestException as exc:
            logger.info(f"{label}\tstatus=ERROR\tbytes=0\t({exc.__class__.__name__})")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
