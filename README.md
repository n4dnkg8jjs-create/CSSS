# Content Synchronization Service

Fetches a list of URLs and archives them locally: direct file links are
streamed into `assets/`, webpages are saved as HTML into `pages/`. Built for
resilient, polite archival of sites you are authorized to pull (e.g. your own
documentation sites).

## Components

| File | Purpose |
|------|---------|
| `content_sync.py` | The sync engine + CLI |
| `app.py` | Flask backend for the web admin panel |
| `admin.html` | Admin panel (readable source) |
| `admin.min.html` | Legacy packed build; the app serves `admin.html` |
| `build.py` | Produces `admin.min.html` from `admin.html` |
| `secure_store.py` | AES-256-GCM encryption helpers |
| `decrypt.py` | Recovers encrypted `.enc` files |

## Install

```bash
pip install requests flask cryptography rjsmin rcssmin
```

## CLI usage

```bash
python3 content_sync.py https://docs.example.com https://docs.example.com/guide.pdf
python3 content_sync.py --url-file urls.txt --rotate-user-agent --encrypt
```

Key flags: `--rotate-user-agent`, `--ignore-robots`, `--insecure` (disables TLS
verification — unsafe, internal certs only), `--encrypt` (AES-256-GCM at rest),
`--no-url-log`, plus `--retries`, `--backoff`, `--delay-min/-max`, `--timeout`.

## Web admin panel

The panel is **login-protected**. Set an access code before starting (it is read
from the environment, never hardcoded):

```bash
cp .env.example .env        # then edit .env and set PANEL_ACCESS_CODE
python3 app.py              # serves http://127.0.0.1:8000 (login required)
```

`.env` is gitignored, so your code is never committed. The server refuses to
start without `PANEL_ACCESS_CODE` set, and every route (page + API) is checked
server-side, so the API cannot be hit without signing in.

Every CLI feature is a control in the panel: URL list, User-Agent + rotation,
robots.txt, TLS toggle, encryption + passphrase, hide-URLs-in-log, retries,
backoff, delays, timeout, with a live progress/status view. Nothing is fetched
until you press **Start sync**.

## Website viewer

The web panel includes an interactive viewer for public websites. Viewer pages and
their HTTP requests pass through the Render service so the DNS setting can apply
to the page and its resources. Private and internal destinations are rejected on
each proxy request. The viewer can expand to full screen.

The **DNS over HTTPS** switch resolves website names through Cloudflare's DoH
endpoint by default. Set `VIEWER_DOH_ENDPOINT` to another HTTPS JSON DoH endpoint
if you use a different resolver. With DoH disabled, the Render host resolver is
used. DoH encrypts DNS queries from Render to the resolver; Render still receives
the page requests. Use `WEBSITE_VIEWER_ALLOWLIST_ONLY=1` to restrict all viewer
requests to domains in `FETCH_ALLOWLIST`.

The proxy supports ordinary HTML, CSS, forms, and many fetch/XHR calls. Some
sites that rely on WebSockets, service workers, strict browser-origin behavior,
or anti-embedding controls may not work in the viewer.

## Run with Docker (local)

Runs the panel in a container, published **only to your machine's loopback**
(`127.0.0.1`) — not reachable from the network. Requires Docker installed.

```bash
cp .env.example .env     # set PANEL_ACCESS_CODE in .env
docker compose up --build
```

Open http://127.0.0.1:8000 and sign in. Your archived files appear in `./assets`
and `./pages` on the host (mounted into the container). Stop with:

```bash
docker compose down
```

The container listens on `0.0.0.0` internally, but `docker-compose.yml` publishes
the port as `127.0.0.1:8000:8000`, so it stays host-only. Do **not** change that
to `8000:8000` (that would expose it on your LAN). This image is for local use;
it is not a public-hosting configuration.

## Easiest: one-click launchers (auto-cleanup)

Two double-clickable launchers for macOS that start the panel and **remove their
own footprint when you quit** (your archive in `./assets` / `./pages` is kept):

- **`run-mac.command`** — builds a throwaway Python virtual environment, runs the
  panel, opens the browser, and **deletes the venv on exit**. Only lasting
  requirement is Python 3 itself.
- **`run-docker.command`** — builds + runs the Docker container, then **removes
  the container, image, and build cache on exit**. (Docker Desktop itself stays
  installed — uninstall that manually if you want it gone.)

Double-click either in Finder (or run from Terminal). On first run it asks you to
set a panel access code, saved to `.env`. Press **Ctrl+C** in the window to stop;
cleanup runs automatically.

**To remove the tool entirely** — double-click **`uninstall.command`**. It stops
any running panel and deletes the virtualenv, archived files, logs, and `.env`.
It then offers to delete the whole project folder too. Both steps need typed
confirmation (`REMOVE`, then `DELETE-ALL`), and it refuses to run against `/` or
your home folder.

> Note: these scripts clean up *the tool's* footprint, not the Python or Docker
> runtimes themselves — removing a whole app from a machine shouldn't happen
> silently from a run script.

## Hosting it (optional, hardened — deploy it yourself)

For a no-install URL (employees just open a link), the repo includes `render.yaml`
and a hardened **hosted mode**. It is **deny-by-default**:

- Enabled by `HOSTED=1` (set in `render.yaml`).
- The app **refuses to start** in hosted mode until `FETCH_ALLOWLIST` is set.
- It only fetches domains in `FETCH_ALLOWLIST`; everything else returns `BLOCKED`.
- It blocks internal/private/link-local addresses (SSRF / cloud-metadata guard).
- It forces TLS verification on and disables User-Agent rotation / robots-bypass.

So there is no state in which a hosted instance is an open "fetch anything" proxy.
Set your own domains in the host's dashboard (never in the code):

```
FETCH_ALLOWLIST=docs.yourcompany.com,help.yourcompany.com
PANEL_ACCESS_CODE=your-login-code
PANEL_SECRET_KEY=any-long-random-string
```

Local runs are unaffected by all of this (no `HOSTED` = unrestricted, localhost).

## Security notes

- **Encryption at rest:** with a passphrase, downloads are AES-256-GCM encrypted
  (`.enc`); output dirs are `0700`, files `0600`. Lost passphrase = unrecoverable
  data. Recover with `python3 decrypt.py pages/*.enc`.
- **The panel has no authentication** and binds to `127.0.0.1` only. Do not
  expose it on a shared or public network without adding an auth gate first.
- Respect the terms of service and `robots.txt` of any site you fetch.
