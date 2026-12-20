#!/usr/bin/env python3
"""Live end-to-end test suite running MS-AdBlocker in Mozilla Firefox 162 via geckodriver."""

from __future__ import annotations

import base64
import functools
import http.server
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
ARTIFACT_DIR = Path("/home/msoliman/.gemini/antigravity/brain/133c2245-e79c-477c-bec2-545561baba15")
ZIP_PATH = ROOT / "dist" / "ms-adblocker-firefox.zip"
SNAP_TMP = Path.home() / ".cache" / "ms-adblocker-ff-test"

TEST_ADS_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>MS-AdBlocker Firefox Test Page</title>
  <style>
    body { font-family: system-ui, sans-serif; padding: 24px; background: #f6f8f7; color: #1b221e; }
    .adsbygoogle, #google_ads_iframe_0, .ms-custom-ad-target {
      background: #ffe0e0; border: 2px dashed #d33; padding: 14px; margin: 12px 0;
    }
    #real-content {
      background: #ffffff; border: 1px solid #dfe5e1; border-radius: 10px; padding: 18px; margin: 12px 0;
    }
    .cookie-banner { background: #fff3cd; padding: 12px; margin: 12px 0; }
  </style>
</head>
<body>
  <h1>MS-AdBlocker Live Verification Page</h1>
  <main id="real-content">
    <h2>Real Article Content</h2>
    <p>This legitimate content must ALWAYS remain visible.</p>
  </main>

  <div class="adsbygoogle" id="ad-box-1" style="width:300px;height:250px;">Simulated Banner Ad (.adsbygoogle)</div>
  <div id="google_ads_iframe_0" style="width:320px;height:120px;">Simulated Ad Frame</div>
  <div class="cookie-banner" id="cookie-box">Simulated Cookie Notice</div>
  <div class="ms-custom-ad-target" id="custom-ad-target" style="width:300px;height:90px;">Custom User Rule Target</div>

  <div id="probe-results">Running probes...</div>

  <script>
    window.__msTestResults = { errors: [], network: {} };
    window.addEventListener("error", (e) => {
      if (e && e.message) window.__msTestResults.errors.push(e.message);
    });

    async function runNetworkProbes() {
      const targets = [
        ["doubleclick", "https://googleads.g.doubleclick.net/pagead/id"],
        ["googlesyndication", "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js"],
        ["analytics", "https://www.google-analytics.com/g/collect"],
        ["local_ad", "/local-ad-test.js"]
      ];
      for (const [name, url] of targets) {
        try {
          const ctrl = new AbortController();
          const t = setTimeout(() => ctrl.abort(), 4000);
          await fetch(url, { mode: "no-cors", cache: "no-store", signal: ctrl.signal });
          clearTimeout(t);
          window.__msTestResults.network[name] = "loaded";
        } catch (err) {
          window.__msTestResults.network[name] = "blocked_or_failed:" + String(err.name || err);
        }
      }
      window.__msTestResults.done = true;
      document.getElementById("probe-results").textContent = JSON.stringify(window.__msTestResults);
    }

    window.__msScriptletChecks = {
      canRunAds: window.canRunAds,
      adblockDetected: window.adblockDetected,
      isAdBlockActive: window.isAdBlockActive,
      popupBlocked: (() => {
        try {
          const w = window.open("https://popads.net/test-popup");
          return w === null || w === undefined;
        } catch {
          return true;
        }
      })()
    };

    runNetworkProbes();
  </script>
</body>
</html>
"""

LANDING_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Stealth Landing</title></head>
<body>
  <pre id="search"></pre>
  <script>
    document.getElementById("search").textContent = location.search;
  </script>
</body>
</html>
"""


class QuietHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/test-ads.html":
            body = TEST_ADS_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
        elif path == "/landing.html":
            body = LANDING_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
        elif path == "/local-ad-test.js":
            body = b"window.__localAdLoaded = true;"
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
        else:
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        pass


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class WebDriver:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url
        self.session_id: str | None = None

    def _req(self, method: str, path: str, body: dict[str, Any] | None = None, timeout: int = 30) -> Any:
        url = f"{self.base_url}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            url,
            data=data,
            method=method,
            headers={"Content-Type": "application/json"} if data is not None else {},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw)["value"] if raw else None
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"WebDriver {method} {path} -> HTTP {e.code}: {err_body}") from e

    def create_session(self, prefs: dict[str, Any] | None = None, ff_env: dict[str, str] | None = None) -> str:
        ff_opts: dict[str, Any] = {
            "args": ["-headless", "--width=1280", "--height=860"],
            "prefs": prefs or {},
            "env": ff_env or {},
        }
        val = self._req(
            "POST",
            "/session",
            {"capabilities": {"alwaysMatch": {"browserName": "firefox", "moz:firefoxOptions": ff_opts}}},
            timeout=60,
        )
        self.session_id = val["sessionId"]
        return self.session_id

    def delete_session(self) -> None:
        if self.session_id:
            try:
                self._req("DELETE", f"/session/{self.session_id}")
            except Exception:
                pass
            self.session_id = None

    def install_addon(self, zip_path: Path, temporary: bool = True) -> str:
        b64 = base64.b64encode(zip_path.read_bytes()).decode("ascii")
        return self._req(
            "POST",
            f"/session/{self.session_id}/moz/addon/install",
            {"addon": b64, "temporary": temporary},
        )

    def set_context(self, ctx: str) -> None:
        self._req("POST", f"/session/{self.session_id}/moz/context", {"context": ctx})

    def get(self, url: str) -> None:
        self._req("POST", f"/session/{self.session_id}/url", {"url": url}, timeout=45)

    def get_url(self) -> str:
        return self._req("GET", f"/session/{self.session_id}/url")

    def execute(self, script: str, args: list[Any] | None = None) -> Any:
        return self._req(
            "POST",
            f"/session/{self.session_id}/execute/sync",
            {"script": script, "args": args or []},
            timeout=30,
        )

    def execute_async(self, script: str, args: list[Any] | None = None, timeout: int = 30) -> Any:
        return self._req(
            "POST",
            f"/session/{self.session_id}/execute/async",
            {"script": script, "args": args or []},
            timeout=timeout,
        )

    def screenshot(self, out_path: Path) -> None:
        b64 = self._req("GET", f"/session/{self.session_id}/screenshot")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(base64.b64decode(b64))

    def set_timeouts(self, script_ms: int = 25000, page_ms: int = 30000) -> None:
        self._req(
            "POST",
            f"/session/{self.session_id}/timeouts",
            {"script": script_ms, "pageLoad": page_ms},
        )


def wait_for_port(port: int, timeout: float = 15.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.15)
    return False


def assert_true(cond: bool, msg: str, results: list[tuple[str, bool, str]], name: str) -> None:
    if cond:
        print(f"  [PASS] {name}: {msg}")
        results.append((name, True, msg))
    else:
        print(f"  [FAIL] {name}: {msg}")
        results.append((name, False, msg))


def discover_extension_uuid(wd: WebDriver, addon_id: str) -> str:
    wd.set_context("chrome")
    try:
        uuid = wd.execute(
            """
            const id = arguments[0];
            try {
              const policy = globalThis.WebExtensionPolicy && WebExtensionPolicy.getByID(id);
              if (policy && policy.mozExtensionHostname) return policy.mozExtensionHostname;
            } catch (e) {}
            const raw = Services.prefs.getStringPref("extensions.webextensions.uuids", "{}");
            const map = JSON.parse(raw);
            return map[id] || "";
            """,
            [addon_id],
        )
    finally:
        wd.set_context("content")
    if not uuid:
        raise RuntimeError(f"Could not find Internal UUID for {addon_id}")
    return uuid


def wait_for_condition(wd: WebDriver, script: str, timeout: float = 10.0) -> Any:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = wd.execute(script)
        if last:
            return last
        time.sleep(0.25)
    return last


def main() -> int:
    if not ZIP_PATH.exists():
        print(f"ERROR: {ZIP_PATH} does not exist. Run python3 scripts/build.py first.")
        return 2

    # Ensure Snap-accessible temp dir inside $HOME
    if SNAP_TMP.exists():
        shutil.rmtree(SNAP_TMP, ignore_errors=True)
    SNAP_TMP.mkdir(parents=True, exist_ok=True)
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)

    # Start local test HTTP server
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), QuietHandler)
    test_port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()
    base_http = f"http://127.0.0.1:{test_port}"
    print(f"Local test server running at {base_http}")

    # Start geckodriver
    gd_port = free_port()
    env = os.environ.copy()
    env["TMPDIR"] = str(SNAP_TMP)
    env["XDG_RUNTIME_DIR"] = str(SNAP_TMP)
    env["MOZ_REMOTE_ALLOW_SYSTEM_ACCESS"] = "1"
    gd_proc = subprocess.Popen(
        ["/snap/bin/geckodriver", "--port", str(gd_port), "--host", "127.0.0.1"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        text=True,
    )

    wd = WebDriver(f"http://127.0.0.1:{gd_port}")
    results: list[tuple[str, bool, str]] = []

    try:
        if not wait_for_port(gd_port, 15.0):
            raise RuntimeError("geckodriver failed to start listening")

        prefs = {
            "extensions.manifestV3.enabled": True,
            "xpinstall.signatures.required": False,
            # Auto-grant origin host permissions in test profile if supported
            "extensions.webextensions.uuids": "{}",
            "dom.disable_open_during_load": False,
        }
        wd.create_session(prefs=prefs)
        wd.set_timeouts(script_ms=25000, page_ms=30000)

        # Install temporary addon
        addon_id = wd.install_addon(ZIP_PATH, temporary=True)
        print(f"Installed addon in Firefox: {addon_id}")
        assert_true(addon_id == "ms-adblocker@local", f"addon id={addon_id}", results, "Addon Install")

        # Discover internal UUID
        uuid = discover_extension_uuid(wd, addon_id)
        ext_origin = f"moz-extension://{uuid}"
        print(f"Extension origin: {ext_origin}")

        # Test 1: Open Options Dashboard & check permissions + filter metadata
        wd.get(f"{ext_origin}/options/options.html")
        time.sleep(1.0)
        has_perm = wd.execute_async(
            """
            const done = arguments[arguments.length - 1];
            const api = globalThis.browser || globalThis.chrome;
            api.permissions.contains({ origins: ["<all_urls>"] }).then(done, () => done(false));
            """
        )
        print(f"Initial <all_urls> host permission granted: {has_perm}")

        if not has_perm:
            # Verify our permission banner is visible when ungranted!
            banner_hidden = wd.execute("return document.getElementById('permBanner').classList.contains('hidden');")
            assert_true(not banner_hidden, "Permission banner shown when <all_urls> ungranted", results, "FF Permission Banner")
            # Grant <all_urls> via Firefox about:addons / ExtensionPermissions internal API (chrome context)
            try:
                wd.set_context("chrome")
                granted_via_chrome = wd.execute_async(
                    """
                    const done = arguments[arguments.length - 1];
                    (async () => {
                      const { ExtensionPermissions } = ChromeUtils.importESModule("resource://gre/modules/ExtensionPermissions.sys.mjs");
                      const { WebExtensionPolicy } = globalThis;
                      const policy = WebExtensionPolicy.getByID(arguments[0]);
                      await ExtensionPermissions.add(arguments[0], { permissions: [], origins: ["<all_urls>"] }, policy ? policy.extension : null);
                      done(true);
                    })().catch(e => done("ERR:" + e));
                    """,
                    [addon_id],
                )
                print(f"Granted <all_urls> via ExtensionPermissions: {granted_via_chrome}")
            finally:
                wd.set_context("content")

            # Wait briefly and reload options
            wd.get(f"{ext_origin}/options/options.html")
            time.sleep(1.0)
            has_perm = wd.execute_async(
                """
                const done = arguments[arguments.length - 1];
                const api = globalThis.browser || globalThis.chrome;
                api.permissions.contains({ origins: ["<all_urls>"] }).then(done, () => done(false));
                """
            )
            print(f"Post-grant <all_urls> permission: {has_perm}")
            # Trigger background sync so MAIN-world scriptlets register now that permission is granted
            wd.execute_async(
                """
                const done = arguments[arguments.length - 1];
                const api = globalThis.browser || globalThis.chrome;
                api.runtime.sendMessage({ type: "TOGGLE_GLOBAL", enabled: true }).then(done, e => done({ ok: false, error: String(e) }));
                """
            )

        assert_true(bool(has_perm), "<all_urls> host permission active", results, "Host Permission Active")

        # Click Filters tab in options and verify all 5 rulesets display rule counts
        wd.execute("document.querySelector('.nav-item[data-tab=\"filters\"]').click();")
        time.sleep(0.5)
        filter_info = wd.execute(
            """
            const cards = document.querySelectorAll('#filtersContainer input[type="checkbox"]');
            const pills = Array.from(document.querySelectorAll('#filtersContainer .badge-pill.pill-green')).map(e => e.textContent);
            return { count: cards.length, pills };
            """
        )
        assert_true(
            filter_info["count"] == 5 and all("network rules" in p for p in filter_info["pills"]),
            f"5 rulesets rendered: {filter_info['pills']}",
            results,
            "Options Filters UI",
        )
        wd.screenshot(ARTIFACT_DIR / "ff_options.png")

        # Verify popup loads cleanly
        wd.get(f"{ext_origin}/popup/popup.html")
        time.sleep(0.7)
        popup_text = wd.execute("return document.body.innerText;")
        assert_true(
            "MS-AdBlocker" in popup_text and "Blocked on this page" in popup_text,
            "Popup rendered cleanly with stats and actions",
            results,
            "Popup UI",
        )
        wd.screenshot(ARTIFACT_DIR / "ff_popup.png")

        # Verify dynamic DNR rules exist in Firefox
        dyn_rules = wd.execute_async(
            """
            const done = arguments[arguments.length - 1];
            const api = globalThis.browser || globalThis.chrome;
            api.declarativeNetRequest.getDynamicRules().then(r => done(r.map(x => ({id: x.id, type: x.action.type}))), e => done([String(e)]));
            """
        )
        print(f"Active dynamic DNR rules in Firefox: {dyn_rules}")
        assert_true(
            isinstance(dyn_rules, list) and len(dyn_rules) >= 2,
            f"Dynamic DNR rules loaded: {dyn_rules}",
            results,
            "Dynamic DNR Rules",
        )

        # Test 2, 3, 4: Load /test-ads.html and verify network, cosmetic, and scriptlets
        wd.get(f"{base_http}/test-ads.html")
        wait_for_condition(wd, "return Boolean(window.__msTestResults && window.__msTestResults.done);", timeout=12.0)
        time.sleep(0.6)

        probe = wd.execute(
            """
            const cs = (id) => {
              const el = document.getElementById(id);
              if (!el) return null;
              const s = getComputedStyle(el);
              return { display: s.display, visibility: s.visibility, height: el.getBoundingClientRect().height };
            };
            return {
              network: window.__msTestResults?.network || {},
              errors: window.__msTestResults?.errors || [],
              scriptlets: window.__msScriptletChecks || {},
              adBox1: cs("ad-box-1"),
              adFrame0: cs("google_ads_iframe_0"),
              cookieBox: cs("cookie-box"),
              customTarget: cs("custom-ad-target"),
              realContent: cs("real-content"),
              hasStyle: Boolean(document.getElementById("ms-adblocker-cosmetic"))
            };
            """
        )
        print(f"Probe results on /test-ads.html: {json.dumps(probe, indent=2)}")

        assert_true(probe["hasStyle"], "Cosmetic <style> injected at document_start", results, "Cosmetic Style Injection")
        assert_true(
            probe["adBox1"]["display"] == "none" and probe["adBox1"]["height"] == 0,
            f".adsbygoogle hidden: {probe['adBox1']}",
            results,
            "Cosmetic Hide .adsbygoogle",
        )
        assert_true(
            probe["adFrame0"]["display"] == "none" and probe["adFrame0"]["height"] == 0,
            f"#google_ads_iframe_0 hidden: {probe['adFrame0']}",
            results,
            "Cosmetic Hide Ad Frame",
        )
        assert_true(
            probe["cookieBox"]["display"] == "none",
            f".cookie-banner hidden: {probe['cookieBox']}",
            results,
            "Annoyance Hide Cookie Banner",
        )
        assert_true(
            probe["realContent"]["display"] != "none" and probe["realContent"]["height"] > 20,
            f"#real-content preserved: {probe['realContent']}",
            results,
            "Real Content Visible",
        )
        assert_true(
            probe["scriptlets"].get("canRunAds") is True
            and probe["scriptlets"].get("adblockDetected") is False
            and probe["scriptlets"].get("popupBlocked") is True,
            f"Scriptlets: {probe['scriptlets']}",
            results,
            "Scriptlet Defusers & Popup Block",
        )
        # Network checks (DNR blocks external ad/tracker domains)
        dc_res = probe["network"].get("doubleclick", "")
        gs_res = probe["network"].get("googlesyndication", "")
        ga_res = probe["network"].get("analytics", "")
        assert_true(
            not dc_res.startswith("loaded") and not gs_res.startswith("loaded") and not ga_res.startswith("loaded"),
            f"doubleclick={dc_res}, googlesyndication={gs_res}, analytics={ga_res}",
            results,
            "Network Ad & Tracker Blocking",
        )
        wd.screenshot(ARTIFACT_DIR / "ff_test_ads.png")

        # Test 5: Stealth Mode URL tracking parameter stripping
        wd.get(f"{base_http}/landing.html?utm_source=ads&fbclid=xyz999&gclid=123&keep=yes")
        time.sleep(0.6)
        search_val = wd.execute("return location.search;")
        assert_true(
            search_val == "?keep=yes",
            f"location.search after Stealth redirect = {search_val!r}",
            results,
            "Stealth URL Param Stripping",
        )

        # Test 6: Custom User Rules (cosmetic + network) via Options UI
        wd.get(f"{ext_origin}/options/options.html")
        time.sleep(0.6)
        wd.execute(
            """
            document.querySelector('.nav-item[data-tab="userrules"]').click();
            const ed = document.getElementById('userRulesInput');
            ed.value = '127.0.0.1##.ms-custom-ad-target\\n||127.0.0.1*/local-ad-test.js';
            ed.dispatchEvent(new Event('input', { bubbles: true }));
            document.getElementById('saveUserRulesBtn').click();
            """
        )
        time.sleep(0.8)
        wd.get(f"{base_http}/test-ads.html")
        wait_for_condition(wd, "return Boolean(window.__msTestResults && window.__msTestResults.done);", timeout=10.0)
        custom_check = wd.execute(
            """
            const el = document.getElementById('custom-ad-target');
            const s = getComputedStyle(el);
            return { display: s.display, height: el.getBoundingClientRect().height, localAd: window.__msTestResults.network.local_ad };
            """
        )
        assert_true(
            custom_check["display"] == "none" and not str(custom_check["localAd"]).startswith("loaded"),
            f"User rule results: {custom_check}",
            results,
            "Custom User Rules (Cosmetic + Network)",
        )

        # Test 7: Allowlist pauses protection on 127.0.0.1, then removing resumes it
        wd.get(f"{ext_origin}/options/options.html")
        time.sleep(0.6)
        wd.execute_async(
            """
            const done = arguments[arguments.length - 1];
            const api = globalThis.browser || globalThis.chrome;
            api.runtime.sendMessage({ type: "UPDATE_ALLOWLIST", allowlist: ["127.0.0.1"] }).then(done);
            """
        )
        wd.get(f"{base_http}/test-ads.html")
        wait_for_condition(wd, "return Boolean(window.__msTestResults && window.__msTestResults.done);", timeout=10.0)
        allow_check = wd.execute(
            """
            return {
              adDisplay: getComputedStyle(document.getElementById('ad-box-1')).display,
              customDisplay: getComputedStyle(document.getElementById('custom-ad-target')).display,
              localAd: window.__msTestResults.network.local_ad
            };
            """
        )
        assert_true(
            allow_check["adDisplay"] != "none" and allow_check["customDisplay"] != "none" and allow_check["localAd"] == "loaded",
            f"Allowlisted site bypasses rules: {allow_check}",
            results,
            "Allowlist Bypass",
        )

        # Remove 127.0.0.1 from allowlist and confirm blocking resumes
        wd.get(f"{ext_origin}/options/options.html")
        time.sleep(0.5)
        wd.execute_async(
            """
            const done = arguments[arguments.length - 1];
            const api = globalThis.browser || globalThis.chrome;
            api.runtime.sendMessage({ type: "UPDATE_ALLOWLIST", allowlist: [] }).then(done);
            """
        )
        wd.get(f"{base_http}/test-ads.html")
        time.sleep(0.6)
        resumed_display = wd.execute("return getComputedStyle(document.getElementById('ad-box-1')).display;")
        assert_true(resumed_display == "none", f"After removing allowlist, display={resumed_display}", results, "Allowlist Resume")

        # Test 8: Visual Element Picker injection via background script message
        wd.execute("window.scrollTo(0, 0);")
        wd.get(f"{ext_origin}/options/options.html")
        time.sleep(0.4)
        tabs_info = wd.execute_async(
            """
            const done = arguments[arguments.length - 1];
            const api = globalThis.browser || globalThis.chrome;
            api.tabs.query({}).then(ts => done(ts.map(t => ({id: t.id, url: t.url}))));
            """
        )
        # Open test page in a dedicated tab via tabs.create so we can launch picker directly
        picker_tab = wd.execute_async(
            """
            const done = arguments[arguments.length - 1];
            const api = globalThis.browser || globalThis.chrome;
            api.tabs.create({ url: arguments[0], active: true }).then(t => done(t.id));
            """,
            [f"{base_http}/test-ads.html"],
        )
        time.sleep(1.0)
        launch_res = wd.execute_async(
            """
            const done = arguments[arguments.length - 1];
            const api = globalThis.browser || globalThis.chrome;
            api.runtime.sendMessage({ type: "LAUNCH_PICKER", tabId: arguments[0] }).then(done);
            """,
            [picker_tab],
        )
        time.sleep(0.6)
        # Verify picker Shadow DOM mounted in the tab
        handles = wd._req("GET", f"/session/{wd.session_id}/window/handles")
        wd._req("POST", f"/session/{wd.session_id}/window", {"handle": handles[-1]})
        picker_check = wd.execute(
            """
            const host = document.getElementById('ms-adblocker-picker-host');
            const sr = host && host.shadowRoot;
            const target = document.querySelector('#real-content h2');
            let panelOpen = false, hasSlider = false, previewWorks = false;
            if (host && sr && target) {
              const r = target.getBoundingClientRect();
              const cx = r.left + r.width / 2;
              const cy = r.top + r.height / 2;
              document.dispatchEvent(new MouseEvent('mousemove', { clientX: cx, clientY: cy, bubbles: true, cancelable: true }));
              document.dispatchEvent(new MouseEvent('click', { clientX: cx, clientY: cy, bubbles: true, cancelable: true }));
              const panel = sr.querySelector('.panel');
              const slider = sr.querySelector('input[type="range"]');
              panelOpen = Boolean(panel && panel.classList.contains('open'));
              hasSlider = Boolean(slider);
              const previewBtn = Array.from(sr.querySelectorAll('button')).find(b => b.textContent === 'Preview');
              if (previewBtn) {
                previewBtn.click();
                previewWorks = getComputedStyle(target).display === 'none';
                previewBtn.click(); // unpreview
              }
            }
            return { mounted: Boolean(host), hasShadow: Boolean(sr), panelOpen, hasSlider, previewWorks };
            """
        )
        assert_true(
            bool(launch_res.get("ok"))
            and picker_check["mounted"]
            and picker_check["hasShadow"]
            and picker_check["panelOpen"]
            and picker_check["hasSlider"]
            and picker_check["previewWorks"],
            f"launch={launch_res}, host={picker_check}",
            results,
            "Element Picker Assistant & Preview",
        )
        wd.screenshot(ARTIFACT_DIR / "ff_picker.png")
        # Close picker cleanly via Escape event and confirm target restored
        wd.execute("document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));")
        restored_disp = wd.execute("return getComputedStyle(document.getElementById('real-content')).display;")
        assert_true(restored_disp != "none", f"Target visible after Escape: {restored_disp}", results, "Element Picker Cancel Restore")

        # Test 9: Filtering Log UI shows live recorded events
        wd.get(f"{ext_origin}/log/log.html")
        time.sleep(0.9)
        log_info = wd.execute(
            """
            const rows = document.querySelectorAll('#logBody tr').length;
            const countText = document.getElementById('entryCount').textContent;
            const statuses = Array.from(document.querySelectorAll('#logBody .badge-pill')).map(e => e.textContent);
            const sites = Array.from(document.querySelectorAll('#logBody tr td:nth-child(4)')).map(e => e.textContent);
            const firstRow = document.querySelector('#logBody tr');
            if (firstRow) firstRow.click();
            const drawerOpen = !document.getElementById('detailDrawer').classList.contains('hidden');
            return { rows, countText, drawerOpen, hasBlocked: statuses.includes('blocked'), sampleSites: sites.slice(0, 6) };
            """
        )
        assert_true(
            log_info["rows"] > 0 and log_info["drawerOpen"] and log_info["hasBlocked"],
            f"Log rows={log_info['rows']}, drawerOpen={log_info['drawerOpen']}, hasBlocked={log_info['hasBlocked']}, sites={log_info['sampleSites']}",
            results,
            "Filtering Log UI & Drawer",
        )
        wd.screenshot(ARTIFACT_DIR / "ff_log.png")

        # Test 10: Active public ad-blocker benchmark (adblock.turtlecute.org)
        try:
            wd.get("https://adblock.turtlecute.org/")
            # Wait until Share button becomes enabled or total count stops being empty (up to 25s)
            wait_for_condition(
                wd,
                """
                const shareBtn = Array.from(document.querySelectorAll('button')).find(b => /share/i.test(b.textContent || ''));
                const txt = document.body ? document.body.innerText : '';
                return Boolean((shareBtn && !shareBtn.disabled) || /Total:\\s*\\d+/i.test(txt));
                """,
                timeout=25.0,
            )
            time.sleep(1.5)
            bench = wd.execute(
                """
                const txt = document.body ? document.body.innerText : '';
                const lines = txt.split('\\n').map(l => l.trim()).filter(Boolean);
                const pct = lines.find(l => /^\\d{1,3}%$/.test(l)) || 'unknown';
                const total = lines.find(l => /Total:/i.test(l)) || '';
                const missed = [];
                document.querySelectorAll('[class*="fail"], [class*="error"], [data-status="unblocked"]').forEach(el => {
                  const t = (el.textContent || '').trim().slice(0, 60);
                  if (t) missed.push(t);
                });
                return { pct, total, summary: lines.slice(0, 28), missed: missed.slice(0, 30) };
                """
            )
            print(f"  [INFO] Live adblock.turtlecute.org REAL score: {bench['pct']} | {bench['total']}")
            print(f"  [INFO] Summary lines: {bench['summary'][:16]}")
            wd.screenshot(ARTIFACT_DIR / "ff_benchmark.png")
        except Exception as exc:
            print(f"  [INFO] turtlecute benchmark skipped: {exc}")

    finally:
        wd.delete_session()
        gd_proc.terminate()
        try:
            gd_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            gd_proc.kill()
        server.shutdown()
        server.server_close()

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\n=== Firefox 162 E2E Summary: {passed}/{total} PASSED ===")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
