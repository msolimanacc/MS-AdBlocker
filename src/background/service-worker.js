/**
 * MS-AdBlocker Background Service Worker (Manifest V3 — Chrome & Firefox).
 * All event listeners are registered synchronously at the top level.
 * Zero mutable global user/session state — backed by chrome.storage.local & session.
 */

import {
  api,
  extractHostname,
  getActiveTab,
  isFilterableUrl,
  isSiteProtected,
  normalizeDomain,
  sendTabMessageSafe,
} from "../shared/browser-api.js";
import {
  DEFAULT_SETTINGS,
  DEFAULT_STATS,
  PAUSE_ALARM_NAME,
  RULESETS,
} from "../shared/constants.js";
import { parseUserRules } from "../shared/rule-parser.js";
import {
  getCosmeticBundleForHost,
  getRulesMetadata,
  syncAllRules,
} from "./dnr-manager.js";
import {
  clearLog,
  getLogEntries,
  getTabCount,
  recordEvent,
  removeTabStats,
  resetAllStats,
  resetTabStats,
  updateTabBadge,
} from "./stats-log.js";

const MENU_BLOCK_ELEMENT = "ms-block-element";
const MENU_TOGGLE_SITE = "ms-toggle-site";

// Short-lived requestId dedup cache (purely transient optimization between DNR debug & webRequest).
const debugMatchedRequestIds = new Set();

async function getSettings() {
  const data = await api.storage.local.get("settings");
  const stored = data.settings || {};
  return {
    ...DEFAULT_SETTINGS,
    ...stored,
    stealth: { ...DEFAULT_SETTINGS.stealth, ...(stored.stealth || {}) },
    ui: { ...DEFAULT_SETTINGS.ui, ...(stored.ui || {}) },
    enabledFilters: Array.isArray(stored.enabledFilters)
      ? stored.enabledFilters
      : [...DEFAULT_SETTINGS.enabledFilters],
    allowlist: Array.isArray(stored.allowlist) ? stored.allowlist : [],
  };
}

async function saveSettings(next) {
  await api.storage.local.set({ settings: next });
  return next;
}

async function getStats() {
  const { stats } = await api.storage.local.get("stats");
  return stats || structuredClone(DEFAULT_STATS);
}

function registerContextMenus() {
  if (!api.contextMenus) return;
  try {
    api.contextMenus.removeAll(() => {
      void api.runtime.lastError;
      api.contextMenus.create({
        id: MENU_BLOCK_ELEMENT,
        title: "MS-AdBlocker: Block element on this page",
        contexts: ["page", "frame", "image", "link", "video"],
      });
      api.contextMenus.create({
        id: MENU_TOGGLE_SITE,
        title: "MS-AdBlocker: Pause / Resume on this site",
        contexts: ["page"],
      });
    });
  } catch (err) {
    console.warn("MS-AdBlocker: contextMenus setup failed", err);
  }
}

async function launchPickerOnTab(tabId) {
  if (typeof tabId !== "number" || tabId < 0) return { ok: false, error: "Invalid tab" };
  try {
    await api.scripting.executeScript({
      target: { tabId },
      files: ["content/picker.js"],
    });
    return { ok: true };
  } catch (err) {
    return { ok: false, error: String(err?.message || err) };
  }
}

async function toggleSiteAllowlist(hostname, tabId) {
  const domain = normalizeDomain(hostname);
  if (!domain) return { ok: false, error: "Invalid hostname" };
  const settings = await getSettings();
  const list = [...settings.allowlist];
  const idx = list.indexOf(domain);
  let added = false;
  if (idx === -1) {
    list.push(domain);
    added = true;
  } else {
    list.splice(idx, 1);
  }
  const updated = await saveSettings({ ...settings, allowlist: list });
  await syncAllRules(updated);
  if (typeof tabId === "number" && tabId >= 0) {
    await updateTabBadge(tabId, updated);
  }
  return {
    ok: true,
    domain,
    listed: added,
    siteProtected: isSiteProtected(domain, updated),
    settings: updated,
  };
}

function appendUserRuleLine(existing, newRule) {
  const line = String(newRule || "").trim();
  if (!line) return existing || "";
  const lines = String(existing || "")
    .split(/\r?\n/)
    .map((l) => l.trim());
  if (lines.includes(line)) return existing || "";
  return existing && existing.trim() ? `${existing.trim()}\n${line}` : line;
}

// =========================================================================
// Synchronous Top-Level Event Listener Registration
// =========================================================================

api.runtime.onInstalled.addListener(async (details) => {
  const existing = await api.storage.local.get(["settings", "stats"]);
  const settings = existing.settings
    ? await getSettings()
    : await saveSettings(structuredClone(DEFAULT_SETTINGS));

  if (!existing.stats) {
    await api.storage.local.set({ stats: structuredClone(DEFAULT_STATS) });
  }

  await syncAllRules(settings);
  registerContextMenus();

  const tab = await getActiveTab();
  if (tab?.id != null) {
    await updateTabBadge(tab.id, settings);
  }
  if (details.reason === "install") {
    console.info("MS-AdBlocker installed and active.");
  }
});

api.runtime.onStartup.addListener(async () => {
  const settings = await getSettings();
  await syncAllRules(settings);
  registerContextMenus();
});

if (api.alarms) {
  api.alarms.onAlarm.addListener(async (alarm) => {
    if (alarm?.name !== PAUSE_ALARM_NAME) return;
    const settings = await getSettings();
    const updated = await saveSettings({ ...settings, enabled: true, pauseUntil: null });
    await syncAllRules(updated);
    const tab = await getActiveTab();
    if (tab?.id != null) await updateTabBadge(tab.id, updated);
  });
}

if (api.contextMenus) {
  api.contextMenus.onClicked.addListener(async (info, tab) => {
    if (!tab?.id || !isFilterableUrl(tab.url)) return;
    if (info.menuItemId === MENU_BLOCK_ELEMENT) {
      await launchPickerOnTab(tab.id);
      return;
    }
    if (info.menuItemId === MENU_TOGGLE_SITE) {
      const host = extractHostname(tab.url);
      const res = await toggleSiteAllowlist(host, tab.id);
      if (res.ok) {
        const msg = res.siteProtected
          ? `MS-AdBlocker resumed on ${host}`
          : `MS-AdBlocker paused on ${host}`;
        await sendTabMessageSafe(tab.id, { type: "SHOW_TOAST", text: msg });
      }
    }
  });
}

api.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status === "loading" && changeInfo.url) {
    const host = isFilterableUrl(changeInfo.url) ? extractHostname(changeInfo.url) : "";
    await resetTabStats(tabId, host);
  }
  if (changeInfo.status === "complete" || changeInfo.url) {
    const settings = await getSettings();
    await updateTabBadge(tabId, settings);
  } else if (tab?.active && changeInfo.status === "loading") {
    const settings = await getSettings();
    await updateTabBadge(tabId, settings);
  }
});

api.tabs.onActivated.addListener(async ({ tabId }) => {
  const settings = await getSettings();
  await updateTabBadge(tabId, settings);
});

api.tabs.onRemoved.addListener(async (tabId) => {
  await removeTabStats(tabId);
});

// Dev-only exact DNR rule attribution (--dev build adds declarativeNetRequestFeedback)
if (api.declarativeNetRequest?.onRuleMatchedDebug) {
  api.declarativeNetRequest.onRuleMatchedDebug.addListener(async (info) => {
    try {
      const req = info?.request;
      if (!req || !isFilterableUrl(req.url)) return;
      if (req.requestId) {
        debugMatchedRequestIds.add(req.requestId);
        if (debugMatchedRequestIds.size > 1000) {
          const first = debugMatchedRequestIds.values().next().value;
          debugMatchedRequestIds.delete(first);
        }
      }
      const host = extractHostname(req.initiator || req.originUrl || req.url);
      await recordEvent({
        tabId: req.tabId,
        hostname: host,
        url: req.url,
        type: req.type || "other",
        status: info.rule?.rulesetId ? "blocked" : "blocked",
        source: info.rule?.rulesetId || "dynamic",
        rule: `#${info.rule?.ruleId ?? "?"}`,
      });
      if (req.tabId >= 0) {
        const settings = await getSettings();
        await updateTabBadge(req.tabId, settings);
      }
    } catch {
      // Non-fatal telemetry error.
    }
  });
}

// Read-only webRequest observers for cross-browser production Filtering Log & badge counter.
if (api.webRequest?.onErrorOccurred) {
  api.webRequest.onErrorOccurred.addListener(
    async (details) => {
      try {
        if (!details || details.tabId < 0 || !isFilterableUrl(details.url)) return;
        const errText = String(details.error || "");
        const blocked =
          errText.includes("ERR_BLOCKED_BY_CLIENT") ||
          errText.includes("NS_ERROR_ABORT") ||
          errText.includes("NS_ERROR_BLOCKED_BY_CONTENT") ||
          errText.includes("BLOCKED");
        if (!blocked) return;
        if (details.requestId && debugMatchedRequestIds.has(details.requestId)) return;

        const settings = await getSettings();
        const host =
          details.type === "main_frame"
            ? extractHostname(details.url)
            : extractHostname(details.originUrl || details.documentUrl || details.initiator || details.url);
        if (!isSiteProtected(host, settings)) return;

        await recordEvent({
          tabId: details.tabId,
          hostname: host,
          url: details.url,
          type: details.type || "other",
          status: "blocked",
          source: "DNR Network",
          rule: errText,
        });
        await updateTabBadge(details.tabId, settings);
      } catch {
        // Non-fatal observer error.
      }
    },
    { urls: ["http://*/*", "https://*/*"] }
  );
}

if (api.webRequest?.onCompleted) {
  api.webRequest.onCompleted.addListener(
    async (details) => {
      try {
        if (!details || details.tabId < 0 || !isFilterableUrl(details.url)) return;
        // Record main documents & key third-party resource types for Filtering Log visibility
        if (
          details.type !== "main_frame" &&
          details.type !== "script" &&
          details.type !== "sub_frame" &&
          details.type !== "xmlhttprequest"
        ) {
          return;
        }
        const host =
          details.type === "main_frame"
            ? extractHostname(details.url)
            : extractHostname(details.originUrl || details.documentUrl || details.initiator || details.url);
        await recordEvent({
          tabId: details.tabId,
          hostname: host,
          url: details.url,
          type: details.type || "other",
          status: "allowed",
          source: "network",
          rule: `${details.statusCode}`,
        });
      } catch {
        // Non-fatal observer error.
      }
    },
    { urls: ["http://*/*", "https://*/*"] }
  );
}

// =========================================================================
// Message Router (always returns true for async responses)
// =========================================================================

async function handleMessage(message, sender) {
  const type = message?.type;

  switch (type) {
    case "GET_POPUP_STATE": {
      const settings = await getSettings();
      const stats = await getStats();
      const tab = await getActiveTab();
      const filterable = Boolean(tab?.url && isFilterableUrl(tab.url));
      const hostname = filterable ? extractHostname(tab.url) : "";
      const tabBlocked = tab?.id != null ? await getTabCount(tab.id) : 0;
      return {
        ok: true,
        settings,
        stats,
        tab: tab
          ? { id: tab.id, url: tab.url || "", title: tab.title || "", hostname, filterable }
          : null,
        siteProtected: filterable ? isSiteProtected(hostname, settings) : settings.enabled,
        tabBlocked,
      };
    }

    case "TOGGLE_GLOBAL": {
      const settings = await getSettings();
      const nextEnabled =
        typeof message.enabled === "boolean" ? message.enabled : !settings.enabled;
      if (api.alarms && nextEnabled) {
        await api.alarms.clear(PAUSE_ALARM_NAME);
      }
      const updated = await saveSettings({
        ...settings,
        enabled: nextEnabled,
        pauseUntil: null,
      });
      await syncAllRules(updated);
      const tab = await getActiveTab();
      if (tab?.id != null) await updateTabBadge(tab.id, updated);
      return { ok: true, settings: updated };
    }

    case "PAUSE_TEMPORARY": {
      const seconds = Math.max(5, Math.min(3600, Number(message.seconds) || 30));
      const settings = await getSettings();
      const pauseUntil = Date.now() + seconds * 1000;
      const updated = await saveSettings({
        ...settings,
        enabled: false,
        pauseUntil,
      });
      if (api.alarms) {
        await api.alarms.create(PAUSE_ALARM_NAME, { when: pauseUntil });
      }
      await syncAllRules(updated);
      const tab = await getActiveTab();
      if (tab?.id != null) await updateTabBadge(tab.id, updated);
      return { ok: true, settings: updated };
    }

    case "TOGGLE_SITE_ALLOWLIST": {
      const tab = await getActiveTab();
      const host = message.hostname || (tab?.url ? extractHostname(tab.url) : "");
      return await toggleSiteAllowlist(host, tab?.id ?? -1);
    }

    case "TOGGLE_FILTER": {
      const settings = await getSettings();
      const id = String(message.rulesetId || "");
      const validIds = new Set(RULESETS.map((r) => r.id));
      if (!validIds.has(id)) return { ok: false, error: "Unknown ruleset" };
      const nextSet = new Set(settings.enabledFilters);
      if (message.enabled) nextSet.add(id);
      else nextSet.delete(id);
      const updated = await saveSettings({
        ...settings,
        enabledFilters: Array.from(nextSet),
      });
      await syncAllRules(updated);
      return { ok: true, settings: updated };
    }

    case "UPDATE_STEALTH": {
      const settings = await getSettings();
      const updated = await saveSettings({
        ...settings,
        stealth: { ...settings.stealth, ...(message.stealth || {}) },
      });
      await syncAllRules(updated);
      return { ok: true, settings: updated };
    }

    case "UPDATE_ALLOWLIST": {
      const settings = await getSettings();
      const cleaned = Array.from(
        new Set(
          (Array.isArray(message.allowlist) ? message.allowlist : settings.allowlist)
            .map(normalizeDomain)
            .filter(Boolean)
        )
      );
      const updated = await saveSettings({
        ...settings,
        allowlist: cleaned,
        allowlistInverted:
          typeof message.allowlistInverted === "boolean"
            ? message.allowlistInverted
            : settings.allowlistInverted,
      });
      await syncAllRules(updated);
      const tab = await getActiveTab();
      if (tab?.id != null) await updateTabBadge(tab.id, updated);
      return { ok: true, settings: updated };
    }

    case "UPDATE_UI_PREFS": {
      const settings = await getSettings();
      const updated = await saveSettings({
        ...settings,
        ui: { ...settings.ui, ...(message.ui || {}) },
      });
      const tab = await getActiveTab();
      if (tab?.id != null) await updateTabBadge(tab.id, updated);
      return { ok: true, settings: updated };
    }

    case "SAVE_USER_RULES": {
      const settings = await getSettings();
      const raw = String(message.userRules ?? "");
      const parsed = parseUserRules(raw);
      const updated = await saveSettings({ ...settings, userRules: raw });
      const dyn = await syncAllRules(updated);
      return {
        ok: true,
        settings: updated,
        stats: parsed.stats,
        warnings: parsed.warnings,
        dnrStatus: dyn,
      };
    }

    case "ADD_USER_RULE": {
      const ruleText = String(message.rule || "").trim();
      if (!ruleText) return { ok: false, error: "Empty rule" };
      const settings = await getSettings();
      const nextRaw = appendUserRuleLine(settings.userRules, ruleText);
      const parsed = parseUserRules(nextRaw);
      const updated = await saveSettings({ ...settings, userRules: nextRaw });
      await syncAllRules(updated);

      if (message.applyToTab && typeof message.tabId === "number") {
        await sendTabMessageSafe(message.tabId, {
          type: "APPLY_COSMETIC_RULE",
          rule: ruleText,
        });
      } else if (sender?.tab?.id != null && ruleText.includes("##")) {
        const selector = ruleText.split("##").slice(1).join("##").trim();
        if (selector) {
          await sendTabMessageSafe(sender.tab.id, {
            type: "APPLY_COSMETIC_RULE",
            selector,
          });
          await sendTabMessageSafe(sender.tab.id, {
            type: "SHOW_TOAST",
            text: `Blocked element: ${selector.slice(0, 48)}`,
          });
        }
      }
      return { ok: true, settings: updated, rule: ruleText, stats: parsed.stats };
    }

    case "GET_PAGE_RULES": {
      const settings = await getSettings();
      const hostname =
        message.hostname || extractHostname(sender?.url || sender?.tab?.url || "");
      const bundle = await getCosmeticBundleForHost(hostname, settings);
      return { ok: true, ...bundle };
    }

    case "REPORT_COSMETIC_HITS": {
      const count = Math.max(0, Math.min(500, Number(message.count) || 0));
      if (count > 0 && sender?.tab?.id != null) {
        const settings = await getSettings();
        const host = message.hostname || extractHostname(sender.tab.url || "");
        await recordEvent(
          {
            tabId: sender.tab.id,
            hostname: host,
            url: sender.tab.url || "",
            type: message.kind === "scriptlet" ? "scriptlet" : "cosmetic",
            status: message.kind === "scriptlet" ? "scriptlet" : "cosmetic",
            source: message.kind === "scriptlet" ? "Scriptlet" : "Cosmetic",
            rule: String(message.sampleRule || `${count} hidden`),
          },
          count
        );
        await updateTabBadge(sender.tab.id, settings);
      }
      return { ok: true };
    }

    case "LAUNCH_PICKER": {
      const tabId =
        typeof message.tabId === "number" ? message.tabId : (await getActiveTab())?.id;
      return await launchPickerOnTab(tabId);
    }

    case "GET_LOG": {
      const entries = await getLogEntries();
      const tabs = await api.tabs.query({});
      return {
        ok: true,
        entries,
        tabs: tabs.map((t) => ({
          id: t.id,
          title: t.title || t.url || `Tab ${t.id}`,
          hostname: isFilterableUrl(t.url) ? extractHostname(t.url) : "",
        })),
      };
    }

    case "CLEAR_LOG": {
      await clearLog();
      return { ok: true };
    }

    case "RESET_STATS": {
      await resetAllStats();
      const tab = await getActiveTab();
      if (tab?.id != null) {
        const settings = await getSettings();
        await updateTabBadge(tab.id, settings);
      }
      return { ok: true, stats: structuredClone(DEFAULT_STATS) };
    }

    case "GET_METADATA": {
      const metadata = await getRulesMetadata();
      const settings = await getSettings();
      const stats = await getStats();
      return { ok: true, metadata, settings, stats };
    }

    case "EXPORT_SETTINGS": {
      const settings = await getSettings();
      return {
        ok: true,
        payload: {
          schema: "ms-adblocker-settings-v1",
          exportedAt: new Date().toISOString(),
          settings,
        },
      };
    }

    case "IMPORT_SETTINGS": {
      const incoming = message.payload?.settings || message.payload;
      if (!incoming || typeof incoming !== "object") {
        return { ok: false, error: "Invalid settings JSON format" };
      }
      const validIds = new Set(RULESETS.map((r) => r.id));
      const merged = {
        ...DEFAULT_SETTINGS,
        enabled: typeof incoming.enabled === "boolean" ? incoming.enabled : true,
        pauseUntil: null,
        enabledFilters: Array.isArray(incoming.enabledFilters)
          ? incoming.enabledFilters.filter((id) => validIds.has(id))
          : [...DEFAULT_SETTINGS.enabledFilters],
        allowlist: Array.isArray(incoming.allowlist)
          ? Array.from(new Set(incoming.allowlist.map(normalizeDomain).filter(Boolean)))
          : [],
        allowlistInverted: Boolean(incoming.allowlistInverted),
        userRules: typeof incoming.userRules === "string" ? incoming.userRules : "",
        stealth: { ...DEFAULT_SETTINGS.stealth, ...(incoming.stealth || {}) },
        ui: { ...DEFAULT_SETTINGS.ui, ...(incoming.ui || {}) },
      };
      await saveSettings(merged);
      await syncAllRules(merged);
      return { ok: true, settings: merged };
    }

    default:
      return { ok: false, error: `Unknown message type: ${type}` };
  }
}

api.runtime.onMessage.addListener((message, sender, sendResponse) => {
  (async () => {
    try {
      const result = await handleMessage(message, sender);
      sendResponse(result);
    } catch (err) {
      sendResponse({ ok: false, error: String(err?.message || err) });
    }
  })();
  return true;
});
