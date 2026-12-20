# MS-AdBlocker

A cross-browser **Manifest V3** ad & tracker blocker modeled on the **AdGuard Browser Extension**, built with zero-dependency Vanilla ES Modules and a Python 3.14 filter-list compiler that bundles official AdGuard filter lists for both **Chromium** (Chrome, Edge, Brave, Opera) and **Firefox**.

## Features

- **5 Compiled Official AdGuard Filter Categories:** Ad Blocking (Base + Mobile Ads), Privacy (Tracking Protection + URL Tracking), Annoyances (Cookies, Popups, App Banners), Security (Malicious & Phishing), and Social Media.
- **Cosmetic Hiding & Element Collapsing:** Injects generic and domain CSS rules at `document_start`, evaluates procedural `:has-text()` rules, and collapses leftover blank ad boxes without blocking the main thread.
- **Bundled MV3-Safe Scriptlets:** Built-in anti-adblock defusers, popunder blocker, JSON ad pruning, and YouTube ad-skipping helper (`world: "MAIN"`).
- **AdGuard-Style Popup:** Circular shield toggle per site, global pause, 30-second timed pause, page + total counters, Element Picker trigger, Filtering Log shortcut, and Settings link.
- **Visual Element Picker (Assistant):** Isolated Shadow DOM picker with hover highlight, parent/child range slider, editable CSS selector, match count, live preview, and 1-click blocking.
- **Settings Dashboard:** General (theme, badge, stats, JSON export/import), Filters, Stealth Mode (`utm_*`/`fbclid`/`gclid` stripping, Referer hiding, DNT/GPC, ping blocking), Allowlist (with Inverted mode), User Rules editor (live syntax validation), and About.
- **Live Filtering Log:** Real-time blocked/allowed/cosmetic/scriptlet event stream filterable by tab, status, resource type, and search query, with 1-click Block / Unblock / Allowlist actions.

## Build (Python 3.14 + Pillow)

```bash
# Live build (downloads latest official AdGuard filter lists and caches them in filters/cache/)
python3 scripts/build.py

# Development build (includes declarativeNetRequestFeedback for exact DNR rule logging)
python3 scripts/build.py --dev

# Offline build (uses cache or filters/fallback-seed.txt)
python3 scripts/build.py --offline
```

Outputs:
- `dist/chrome/` and `dist/ms-adblocker-chrome.zip`
- `dist/firefox/` and `dist/ms-adblocker-firefox.zip`

## Load in Browser

### Firefox (128+)
1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on…**
3. Select `dist/firefox/manifest.json` (or `dist/ms-adblocker-firefox.zip`).
4. Open the extension popup and click **Grant all-sites permission** if prompted so ad blocking works on every website.

### Chrome / Edge / Brave / Opera (114+)
1. Open `chrome://extensions` (or `edge://extensions`).
2. Enable **Developer mode**.
3. Click **Load unpacked** and select `dist/chrome/`.

## Tests

```bash
# Run unit & build verification suite
python3 -m unittest discover -s tests -v

# Run live end-to-end test suite in Mozilla Firefox via geckodriver
python3 tests/test_firefox_e2e.py
```
