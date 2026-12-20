/**
 * MS-AdBlocker MAIN-world Scriptlet Runner (document_start, zero eval/Function).
 * Registered dynamically via scripting.registerContentScripts so allowlist &
 * global pause exclude it cleanly.
 */

(() => {
  if (globalThis.__msAdBlockerScriptletsLoaded) return;
  globalThis.__msAdBlockerScriptletsLoaded = true;

  const HOST = (location.hostname || "").toLowerCase();
  const appliedKeys = new Set();

  function emitHit(rule) {
    try {
      window.dispatchEvent(
        new CustomEvent("ms-adblocker-scriptlet-hit", { detail: rule })
      );
    } catch {
      // Ignore
    }
  }

  function resolveConstant(raw) {
    switch (raw) {
      case "true":
        return true;
      case "false":
        return false;
      case "null":
        return null;
      case "undefined":
        return undefined;
      case "0":
        return 0;
      case "1":
        return 1;
      case "''":
      case '""':
      case "emptyStr":
        return "";
      case "noopFunc":
        return () => {};
      case "trueFunc":
        return () => true;
      case "falseFunc":
        return () => false;
      case "emptyObj":
        return {};
      case "emptyArr":
        return [];
      default:
        return raw;
    }
  }

  function setConstant(propPath, rawVal) {
    if (!propPath) return;
    const parts = String(propPath).split(".");
    const val = resolveConstant(rawVal);

    const applyOn = (owner, key) => {
      try {
        Object.defineProperty(owner, key, {
          configurable: true,
          enumerable: true,
          get: () => val,
          set: () => {},
        });
      } catch {
        // Property may be non-configurable.
      }
    };

    let target = window;
    for (let i = 0; i < parts.length - 1; i += 1) {
      const p = parts[i];
      if (!target[p] || typeof target[p] !== "object") {
        target[p] = {};
      }
      target = target[p];
    }
    applyOn(target, parts[parts.length - 1]);
  }

  function abortOnProperty(propPath, mode) {
    if (!propPath) return;
    const parts = String(propPath).split(".");
    const prop = parts[parts.length - 1];
    let target = window;
    for (let i = 0; i < parts.length - 1; i += 1) {
      target = target?.[parts[i]];
      if (!target) return;
    }
    const throwAbort = () => {
      emitHit(`abort-on-property-${mode}: ${propPath}`);
      throw new ReferenceError(`MS-AdBlocker aborted ${propPath}`);
    };
    try {
      let current = target[prop];
      Object.defineProperty(target, prop, {
        configurable: true,
        get: () => (mode === "read" ? throwAbort() : current),
        set: (v) => {
          if (mode === "write") throwAbort();
          current = v;
        },
      });
    } catch {
      // Ignore non-configurable property.
    }
  }

  let windowOpenPatched = false;
  const popupBlockPatterns = [];
  function preventWindowOpen(matchStr) {
    if (matchStr) popupBlockPatterns.push(String(matchStr));
    if (windowOpenPatched) return;
    windowOpenPatched = true;
    const origOpen = window.open.bind(window);
    window.open = function msPatchedOpen(url, ...rest) {
      const u = String(url || "");
      for (const pat of popupBlockPatterns) {
        try {
          if (!pat || new RegExp(pat, "i").test(u)) {
            emitHit(`prevent-window-open: ${u.slice(0, 60)}`);
            return null;
          }
        } catch {
          if (u.toLowerCase().includes(pat.toLowerCase())) {
            emitHit(`prevent-window-open: ${u.slice(0, 60)}`);
            return null;
          }
        }
      }
      return origOpen(url, ...rest);
    };
  }

  let jsonPrunePatched = false;
  const jsonPruneProps = new Set();
  function deletePath(obj, path) {
    if (!obj || typeof obj !== "object") return false;
    const parts = path.split(".");
    let cur = obj;
    for (let i = 0; i < parts.length - 1; i += 1) {
      cur = cur?.[parts[i]];
      if (!cur || typeof cur !== "object") return false;
    }
    const last = parts[parts.length - 1];
    if (Object.prototype.hasOwnProperty.call(cur, last)) {
      delete cur[last];
      return true;
    }
    return false;
  }

  function pruneObject(root) {
    if (!root || typeof root !== "object") return root;
    let prunedAny = false;
    for (const prop of jsonPruneProps) {
      if (deletePath(root, prop)) prunedAny = true;
    }
    if (prunedAny) emitHit("json-prune");
    return root;
  }

  function jsonPrune(propsStr) {
    for (const p of String(propsStr || "").split(/\s+/)) {
      if (p) jsonPruneProps.add(p);
    }
    if (jsonPrunePatched) return;
    jsonPrunePatched = true;

    const origParse = JSON.parse;
    JSON.parse = function msPatchedParse(...args) {
      const res = origParse.apply(this, args);
      return pruneObject(res);
    };

    const origJson = Response.prototype.json;
    Response.prototype.json = async function msPatchedResponseJson() {
      const data = await origJson.call(this);
      return pruneObject(data);
    };
  }

  function removeAttr(attrs, selector) {
    const names = String(attrs || "").split(/\s*\|\s*|\s+/).filter(Boolean);
    const sel = selector || "*";
    const run = () => {
      try {
        for (const el of document.querySelectorAll(sel)) {
          for (const a of names) el.removeAttribute(a);
        }
      } catch {
        // Ignore invalid selector.
      }
    };
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", run, { once: true });
    } else {
      run();
    }
  }

  function removeClass(classes, selector) {
    const names = String(classes || "").split(/\s*\|\s*|\s+/).filter(Boolean);
    const sel = selector || "*";
    const run = () => {
      try {
        for (const el of document.querySelectorAll(sel)) {
          for (const c of names) el.classList.remove(c);
        }
      } catch {
        // Ignore invalid selector.
      }
    };
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", run, { once: true });
    } else {
      run();
    }
  }

  function preventTimer(timerName, matchStr, delayMatch) {
    const orig = window[timerName];
    if (typeof orig !== "function") return;
    const needle = String(matchStr || "");
    const targetDelay = delayMatch !== undefined && delayMatch !== "" ? Number(delayMatch) : null;
    window[timerName] = function msPatchedTimer(cb, delay, ...args) {
      const src = typeof cb === "function" ? Function.prototype.toString.call(cb) : String(cb || "");
      const textHit = !needle || src.includes(needle);
      const delayHit = targetDelay === null || Number(delay) === targetDelay;
      if (textHit && delayHit) {
        emitHit(`prevent-${timerName}: ${needle.slice(0, 40)}`);
        return 0;
      }
      return orig.call(this, cb, delay, ...args);
    };
  }

  let ytActive = false;
  function youtubeAdSkip() {
    if (ytActive) return;
    ytActive = true;
    jsonPrune("adPlacements playerAds adSlots");

    const tick = () => {
      const player = document.querySelector(".html5-video-player");
      if (!player) return;
      const adShowing =
        player.classList.contains("ad-showing") ||
        player.classList.contains("ad-interrupting");
      if (!adShowing) return;

      const skipBtn = document.querySelector(
        ".ytp-ad-skip-button, .ytp-ad-skip-button-modern, .ytp-skip-ad-button"
      );
      if (skipBtn && typeof skipBtn.click === "function") {
        skipBtn.click();
        emitHit("youtube-ad-skip: clicked skip");
      }
      const video = player.querySelector("video");
      if (video && Number.isFinite(video.duration) && video.duration > 0) {
        video.muted = true;
        if (video.currentTime < video.duration - 0.1) {
          video.currentTime = video.duration;
          emitHit("youtube-ad-skip: fast-forward");
        }
      }
    };

    const obs = new MutationObserver(() => tick());
    const attach = () => {
      if (document.documentElement) {
        obs.observe(document.documentElement, {
          childList: true,
          subtree: true,
          attributes: true,
          attributeFilter: ["class"],
        });
      }
      tick();
    };
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", attach, { once: true });
    } else {
      attach();
    }
  }

  const REGISTRY = {
    "set-constant": (a) => setConstant(a[0], a[1]),
    "abort-on-property-read": (a) => abortOnProperty(a[0], "read"),
    "abort-on-property-write": (a) => abortOnProperty(a[0], "write"),
    "prevent-window-open": (a) => preventWindowOpen(a[0]),
    "json-prune": (a) => jsonPrune(a[0]),
    "remove-attr": (a) => removeAttr(a[0], a[1]),
    "remove-class": (a) => removeClass(a[0], a[1]),
    "prevent-setTimeout": (a) => preventTimer("setTimeout", a[0], a[1]),
    "prevent-setInterval": (a) => preventTimer("setInterval", a[0], a[1]),
    "youtube-ad-skip": () => youtubeAdSkip(),
  };

  function runDirective(item) {
    if (!item || typeof item.name !== "string") return;
    const fn = REGISTRY[item.name];
    if (!fn) return;
    const key = `${item.name}::${JSON.stringify(item.args || [])}`;
    if (appliedKeys.has(key)) return;
    appliedKeys.add(key);
    try {
      fn(Array.isArray(item.args) ? item.args : []);
    } catch {
      // Never break host page execution.
    }
  }

  // Built-in synchronous document_start protections (only injected when site is protected)
  runDirective({ name: "set-constant", args: ["canRunAds", "true"] });
  runDirective({ name: "set-constant", args: ["adblockDetected", "false"] });
  runDirective({ name: "set-constant", args: ["isAdBlockActive", "false"] });
  runDirective({
    name: "prevent-window-open",
    args: ["popads|popcash|propellerads|adsterra|doubleclick"],
  });

  if (HOST === "youtube.com" || HOST.endsWith(".youtube.com")) {
    runDirective({ name: "youtube-ad-skip", args: [] });
  }

  // Receive additional domain-specific scriptlets from cosmetic.js
  window.addEventListener("ms-adblocker-scriptlets", (ev) => {
    try {
      const list = JSON.parse(String(ev?.detail || "[]"));
      if (Array.isArray(list)) {
        for (const item of list) runDirective(item);
      }
    } catch {
      // Ignore malformed payload.
    }
  });
})();
