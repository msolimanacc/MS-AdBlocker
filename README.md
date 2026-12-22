# MS-AdBlocker

[![Sponsor on GitHub](https://img.shields.io/badge/Sponsor-msolimanacc-ea4aaa?style=flat-square&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/msolimanacc)

A cross-browser **Manifest V3** ad & tracker blocker modeled on the **AdGuard Browser Extension**, built with zero-dependency Vanilla ES Modules and a Python 3.14 filter-list compiler that bundles official AdGuard filter lists for both **Chromium** (Chrome, Edge, Brave, Opera) and **Firefox**.

## Features

- **5 Compiled Official AdGuard Filter Categories:** Ad Blocking (Base + Mobile Ads), Privacy (Tracking Protection + URL Tracking), Annoyances (Cookies, Popups, App Banners), Security (Malicious & Phishing), and Social Media.
- **Cosmetic Hiding & Element Collapsing:** Injects generic and domain CSS rules at `document_start`, evaluates procedural `:has-text()` rules, and collapses leftover blank ad boxes without blocking the main thread.
- **Bundled MV3-Safe Scriptlets:** Built-in anti-adblock defusers, popunder blocker, JSON ad pruning, and YouTube ad-skipping helper (`world: "MAIN"`).
- **AdGuard-Style Popup:** Circular shield toggle per site, global pause, 30-second timed pause, page + total counters, Element Picker trigger, Filtering Log shortcut, and Settings link.
- **Visual Element Picker (Assistant):** Isolated Shadow DOM picker with hover highlight, parent/child range slider, editable CSS selector, match count, live preview, and 1-click blocking.
- **Settings Dashboard:** General (theme, badge, stats, JSON export/import), Filters, Stealth Mode (`utm_*`/`fbclid`/`gclid` stripping, Referer hiding, DNT/GPC, ping blocking), Allowlist (with Inverted mode), User Rules editor (live syntax validation), and About.
- **Live Filtering Log:** Real-time blocked/allowed/cosmetic/scriptlet event stream filterable by tab, status, resource type, and search query, with 1-click Block / Unblock / Allowlist actions.

## Screenshots

| Popup & Protection Overview | Filter Categories |
| :---: | :---: |
| ![MS-AdBlocker Popup](docs/screenshots/popup.png)<br>*Quick shield toggle, per-site & total blocked counters, Element Picker, Filtering Log, and 30-second pause.* | ![Filter Categories](docs/screenshots/filters.png)<br>*Manage compiled official AdGuard filter categories for Ads, Privacy, Annoyances, Security, and Social Widgets.* |

| Stealth Mode (Dark Theme) | Live Filtering Log |
| :---: | :---: |
| ![Stealth Mode (Dark Theme)](docs/screenshots/stealth-dark.png)<br>*Strip tracking URL parameters, hide Referer, send DNT/GPC, and block ping beacons.* | ![Live Filtering Log](docs/screenshots/filtering-log.png)<br>*Inspect requests in real time with one-click domain blocking, unblocking, and allowlisting.* |

### Visual Element Picker
![Visual Element Picker](docs/screenshots/element-picker.png)
*Isolated Shadow DOM picker with parent/child slider, CSS selector match count, live preview, and instant blocking.*

## Build & Package (Python 3.12+ / Pillow / cryptography)

```bash
# Live build (downloads latest official AdGuard filter lists, caches them, packs .crx/.xpi/.zip)
python3 scripts/build.py

# Build offline AND export browser packages + icons into the .NET 10 MVC portal (wwwroot/dl/)
python3 scripts/build.py --offline --sync-web

# Development build (includes declarativeNetRequestFeedback for exact DNR rule logging)
python3 scripts/build.py --dev
```

Outputs in `dist/`:
- `dist/chrome/`, `dist/ms-adblocker-chrome.zip`, `dist/ms-adblocker-chrome.crx` (signed CRX3)
- `dist/firefox/`, `dist/ms-adblocker-firefox.zip`, `dist/ms-adblocker-firefox.xpi`
- `dist/updates.xml` (Chromium self-hosted update manifest) & `dist/catalog.json`

With `--sync-web`, `web/MSAdBlocker.Web/wwwroot/dl/` is populated with per-browser folders (`chrome`, `edge`, `brave`, `opera`, `firefox`, `safari`) plus `catalog.json`.

> **Note:** Signing key `keys/ms-adblocker.pem` is auto-generated on first build so the 32-character Chromium Extension ID stays stable across rebuilds. `keys/` and generated `wwwroot/dl/` binaries are gitignored.

## ASP.NET Core 10 MVC Download Portal

### Run with Docker Compose (image from GHCR)

```bash
docker compose up -d
# Open http://localhost:8080
```

To build the container locally instead of pulling from GHCR:

```bash
docker compose -f docker-compose.yml -f docker-compose.local.yml up --build
```

### Run locally with .NET 10 SDK

```bash
python3 scripts/build.py --offline --sync-web
dotnet run --project web/MSAdBlocker.Web/MSAdBlocker.Web.csproj --urls http://localhost:8080
```

Endpoints:
- `/` — Landing page with browser auto-detection, interactive popup demo, and per-browser install guides
- `/privacy` — Public privacy policy
- `/download/{browser}/{format}` — Validated attachment download (`.crx`, `.xpi`, `.zip`)
- `/dl/{browser}/{filename}` — Direct static package URL with accurate MIME types
- `/dl/updates.xml` — Dynamic Chromium update manifest using the live host
- `/api/catalog` — Build metadata, rule counts, Extension ID, and SHA-256 checksums
- `/health` — Health check endpoint

## Load in Browser

### Firefox (140+)
1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on…** and select `dist/ms-adblocker-firefox.xpi` (or `dist/firefox/manifest.json`).
3. Firefox MV3 is configured with `"action": { "default_area": "navbar" }` and extension-root-relative `/icons/` paths so the emerald shield icon appears directly on the toolbar.
4. Click the icon once and grant all-sites permission if prompted.

### Chrome / Edge / Brave / Opera (114+)
1. Open `chrome://extensions` (or `edge://extensions`, `brave://extensions`, `opera://extensions`).
2. Enable **Developer mode**.
3. Click **Load unpacked** and select `dist/chrome/` (or extract the browser's `.zip` package).
4. On Linux Chromium, Brave, Opera, or Enterprise-managed browsers, you can also install the signed `.crx` package directly (or deploy via `/dl/updates.xml`).

## Tests

```bash
# Run unit & build verification suite
python3 -m unittest discover -s tests -v

# Run live end-to-end test suite in Mozilla Firefox via geckodriver
python3 tests/test_firefox_e2e.py
```

## Support

If you find MS-AdBlocker useful, consider supporting development via [GitHub Sponsors](https://github.com/sponsors/msolimanacc).
