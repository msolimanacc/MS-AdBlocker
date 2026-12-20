/**
 * MS-AdBlocker Cosmetic Filtering Content Script (ISOLATED world, document_start).
 * - Injects generic + domain + user CSS hiding rules before first paint.
 * - Handles procedural :has-text() rules & collapses broken/empty ad containers.
 * - Bridges domain scriptlet directives to scriptlets-main.js via CustomEvent.
 * - Batches DOM scans with requestAnimationFrame + scheduler.yield?.().
 */

(() => {
  if (globalThis.__msAdBlockerCosmeticInit) return;
  globalThis.__msAdBlockerCosmeticInit = true;

  const api = globalThis.browser ?? globalThis.chrome;
  const STYLE_ID = "ms-adblocker-cosmetic";
  const HIDE_ATTR = "data-ms-adblocker-hidden";
  const HOSTNAME = (location.hostname || "").toLowerCase().replace(/\.+$/, "");

  const AD_COLLAPSE_RE =
    /doubleclick|googlesyndication|googleadservices|adnxs|taboola|outbrain|criteo|pubmatic|popads|adservice|pagead/i;

  let activeSelectors = [];
  let activeProcedural = [];
  let styleEl = null;
  let paused = false;
  let reportedCount = 0;
  let scanScheduled = false;
  let hitReportTimer = null;
  let pendingHitDelta = 0;
  let pendingSampleRule = "";
  let observer = null;

  function ensureStyleElement() {
    if (styleEl && styleEl.isConnected) return styleEl;
    const existing = document.getElementById(STYLE_ID);
    if (existing) {
      styleEl = existing;
      return styleEl;
    }
    const el = document.createElement("style");
    el.id = STYLE_ID;
    el.setAttribute("data-ms-adblocker", "true");
    const root = document.head || document.documentElement;
    if (root) root.appendChild(el);
    styleEl = el;
    return styleEl;
  }

  function insertSelectorsSafely(selectors) {
    if (!selectors || selectors.length === 0) return;
    const el = ensureStyleElement();
    if (!el) return;

    // Build forgiving :is()-free chunks via CSSStyleSheet.insertRule so one bad selector never breaks others.
    const sheet = el.sheet;
    if (!sheet) {
      // Fallback when style element isn't yet attached to document.
      const decl = "{display:none!important;visibility:hidden!important;height:0!important;min-height:0!important;max-height:0!important;overflow:hidden!important;}";
      const chunks = [];
      for (let i = 0; i < selectors.length; i += 80) {
        chunks.push(`${selectors.slice(i, i + 80).join(",")}${decl}`);
      }
      el.textContent = (el.textContent ? el.textContent + "\n" : "") + chunks.join("\n");
      return;
    }

    const decl =
      "{display:none!important;visibility:hidden!important;height:0!important;min-height:0!important;max-height:0!important;overflow:hidden!important;}";
    const CHUNK = 60;
    for (let i = 0; i < selectors.length; i += CHUNK) {
      const slice = selectors.slice(i, i + CHUNK);
      try {
        sheet.insertRule(`${slice.join(",")}${decl}`, sheet.cssRules.length);
      } catch {
        // Fallback to single-selector insertion for any chunk with an incompatible selector.
        for (const sel of slice) {
          try {
            sheet.insertRule(`${sel}${decl}`, sheet.cssRules.length);
          } catch {
            // Skip invalid selector cleanly.
          }
        }
      }
    }
  }

  function queueHitReport(delta, sampleRule) {
    if (delta <= 0) return;
    pendingHitDelta += delta;
    if (sampleRule && !pendingSampleRule) pendingSampleRule = sampleRule;
    if (hitReportTimer) return;
    hitReportTimer = setTimeout(() => {
      const count = pendingHitDelta;
      const rule = pendingSampleRule || "cosmetic hide";
      pendingHitDelta = 0;
      pendingSampleRule = "";
      hitReportTimer = null;
      api.runtime
        .sendMessage({
          type: "REPORT_COSMETIC_HITS",
          hostname: HOSTNAME,
          count,
          kind: "cosmetic",
          sampleRule: rule,
        })
        .catch(() => {});
    }, 350);
  }

  function hideElement(el, reason) {
    if (!el || el.nodeType !== 1) return false;
    if (el.getAttribute(HIDE_ATTR) === "1") return false;
    el.setAttribute(HIDE_ATTR, "1");
    el.style.setProperty("display", "none", "important");
    el.style.setProperty("visibility", "hidden", "important");
    el.style.setProperty("height", "0", "important");
    el.style.setProperty("min-height", "0", "important");
    reportedCount += 1;
    queueHitReport(1, reason);
    return true;
  }

  async function runDomScan() {
    if (paused) return;
    const root = document.body || document.documentElement;
    if (!root) return;

    // 1. Procedural :has-text() rules
    if (activeProcedural.length > 0) {
      for (const proc of activeProcedural) {
        let matches = [];
        try {
          matches = Array.from(root.querySelectorAll(proc.selector));
        } catch {
          continue;
        }
        const needle = String(proc.text || "").toLowerCase();
        if (!needle) continue;
        const BATCH = 20;
        for (let i = 0; i < matches.length; i += BATCH) {
          const slice = matches.slice(i, i + BATCH);
          await new Promise((resolve) =>
            requestAnimationFrame(() => {
              for (const node of slice) {
                if (node.getAttribute(HIDE_ATTR) === "1") continue;
                const txt = (node.textContent || "").toLowerCase();
                if (txt.includes(needle)) {
                  hideElement(node, `${proc.selector}:has-text(${proc.text})`);
                }
              }
              resolve();
            })
          );
          if (globalThis.scheduler?.yield) {
            await globalThis.scheduler.yield();
          }
        }
      }
    }

    // 2. Collapse known ad iframes/images that failed or stayed empty
    const mediaNodes = Array.from(root.querySelectorAll("iframe[src], img[src]"));
    if (mediaNodes.length > 0) {
      const BATCH = 25;
      for (let i = 0; i < mediaNodes.length; i += BATCH) {
        const slice = mediaNodes.slice(i, i + BATCH);
        await new Promise((resolve) =>
          requestAnimationFrame(() => {
            for (const node of slice) {
              if (node.getAttribute(HIDE_ATTR) === "1") continue;
              const src = node.getAttribute("src") || "";
              if (!AD_COLLAPSE_RE.test(src)) continue;
              if (node.tagName === "IFRAME") {
                hideElement(node, `collapse iframe ${src.slice(0, 60)}`);
              } else if (node.tagName === "IMG" && node.complete && node.naturalWidth === 0) {
                hideElement(node, `collapse broken ad img`);
              }
            }
            resolve();
          })
        );
      }
    }

    // 3. Report matched CSS-hidden elements count once on initial pass
    if (reportedCount === 0 && activeSelectors.length > 0) {
      let cssHits = 0;
      const sample = activeSelectors.slice(0, 40);
      for (const sel of sample) {
        try {
          const found = root.querySelectorAll(sel);
          if (found.length > 0) cssHits += found.length;
        } catch {
          // Ignore invalid selector
        }
      }
      if (cssHits > 0) {
        reportedCount += cssHits;
        queueHitReport(cssHits, `${cssHits} elements hidden`);
      }
    }
  }

  function scheduleScan() {
    if (scanScheduled || paused) return;
    scanScheduled = true;
    requestAnimationFrame(() => {
      setTimeout(() => {
        scanScheduled = false;
        runDomScan().catch(() => {});
      }, 150);
    });
  }

  function startObserver() {
    if (observer || !document.documentElement) return;
    observer = new MutationObserver((mutations) => {
      for (const m of mutations) {
        if (m.addedNodes && m.addedNodes.length > 0) {
          scheduleScan();
          break;
        }
      }
    });
    observer.observe(document.documentElement, {
      childList: true,
      subtree: true,
    });
  }

  function showToast(text) {
    const hostId = "ms-adblocker-toast-host";
    const old = document.getElementById(hostId);
    if (old) old.remove();

    const host = document.createElement("div");
    host.id = hostId;
    host.style.cssText =
      "position:fixed!important;bottom:20px!important;right:20px!important;z-index:2147483647!important;pointer-events:none!important;";
    const shadow = host.attachShadow({ mode: "open" });
    const box = document.createElement("div");
    box.textContent = text;
    box.style.cssText =
      "background:#1e2125;color:#fff;border:1px solid #67b279;border-radius:10px;padding:10px 16px;font:500 13px/1.4 system-ui,sans-serif;box-shadow:0 8px 24px rgba(0,0,0,.35);";
    shadow.appendChild(box);
    (document.body || document.documentElement).appendChild(host);
    setTimeout(() => host.remove(), 2600);
  }

  // Forward scriptlet hit events from MAIN world to background Filtering Log
  window.addEventListener("ms-adblocker-scriptlet-hit", (ev) => {
    const detail = ev?.detail;
    if (!detail) return;
    api.runtime
      .sendMessage({
        type: "REPORT_COSMETIC_HITS",
        hostname: HOSTNAME,
        count: 1,
        kind: "scriptlet",
        sampleRule: String(detail).slice(0, 120),
      })
      .catch(() => {});
  });

  // Listen for live rules from Element Picker or context menu toast
  api.runtime.onMessage.addListener((message) => {
    if (message?.type === "APPLY_COSMETIC_RULE") {
      const rawRule = String(message.selector || message.rule || "").trim();
      const selector = rawRule.includes("##")
        ? rawRule.split("##").slice(1).join("##").trim()
        : rawRule;
      if (selector) {
        activeSelectors.push(selector);
        insertSelectorsSafely([selector]);
        queueHitReport(1, `user: ${selector}`);
      }
    } else if (message?.type === "SHOW_TOAST" && message.text) {
      showToast(String(message.text));
    }
  });

  async function init() {
    if (!HOSTNAME) return;
    let res = null;
    try {
      res = await api.runtime.sendMessage({
        type: "GET_PAGE_RULES",
        hostname: HOSTNAME,
      });
    } catch {
      return;
    }
    if (!res || !res.ok || res.paused) {
      paused = true;
      return;
    }

    activeSelectors = Array.isArray(res.selectors) ? res.selectors : [];
    activeProcedural = Array.isArray(res.procedural) ? res.procedural : [];

    // Inject CSS immediately at document_start to prevent flicker
    if (activeSelectors.length > 0) {
      insertSelectorsSafely(activeSelectors);
    }

    // Send domain scriptlet directives to MAIN world runner
    if (Array.isArray(res.scriptlets) && res.scriptlets.length > 0) {
      try {
        window.dispatchEvent(
          new CustomEvent("ms-adblocker-scriptlets", {
            detail: JSON.stringify(res.scriptlets),
          })
        );
      } catch {
        // Ignore dispatch errors
      }
    }

    const onReady = () => {
      insertSelectorsSafely([]);
      scheduleScan();
      startObserver();
    };
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", onReady, { once: true });
    } else {
      onReady();
    }
    window.addEventListener("load", () => scheduleScan(), { once: true });
  }

  init();
})();
