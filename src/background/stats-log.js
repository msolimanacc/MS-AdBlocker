/**
 * Storage-backed stats, Filtering Log ring buffer, and badge/icon updater.
 * Uses NO persistent global state: local storage for counters, session storage for tab stats & log.
 */

import {
  api,
  extractHostname,
  formatCount,
  getTodayKey,
  isFilterableUrl,
  isSiteProtected,
} from "../shared/browser-api.js";
import { DEFAULT_STATS, MAX_LOG_ENTRIES } from "../shared/constants.js";

// Serializes concurrent read-modify-write storage updates within one SW turn.
let writeChain = Promise.resolve();

function enqueue(fn) {
  const next = writeChain.then(fn, fn);
  writeChain = next.catch(() => {});
  return next;
}

const ACTIVE_ICONS = {
  16: "/icons/icon-16.png",
  32: "/icons/icon-32.png",
  48: "/icons/icon-48.png",
  128: "/icons/icon-128.png",
};

const PAUSED_ICONS = {
  16: "/icons/icon-paused-16.png",
  32: "/icons/icon-paused-32.png",
  48: "/icons/icon-paused-48.png",
  128: "/icons/icon-paused-128.png",
};

/** Ensure session storage exists (fallback to local if browser lacks storage.session). */
function getSessionStore() {
  return api.storage.session ?? api.storage.local;
}

/** Record a network, cosmetic, or scriptlet filtering event. */
export function recordEvent(event, countDelta = 1) {
  return enqueue(async () => {
    const store = getSessionStore();
    const { tabStats = {}, filteringLog = [] } = await store.get([
      "tabStats",
      "filteringLog",
    ]);

    const ts = Date.now();
    const id = `${ts}-${Math.random().toString(36).slice(2, 8)}`;
    const entry = {
      id,
      ts,
      tabId: typeof event.tabId === "number" ? event.tabId : -1,
      hostname: event.hostname || "",
      url: event.url || "",
      type: event.type || "other",
      status: event.status || "allowed",
      source: event.source || "",
      rule: event.rule || "",
    };

    const nextLog = [entry, ...filteringLog];
    if (nextLog.length > MAX_LOG_ENTRIES) {
      nextLog.length = MAX_LOG_ENTRIES;
    }

    const isBlock =
      entry.status === "blocked" ||
      entry.status === "cosmetic" ||
      entry.status === "scriptlet";

    if (isBlock && entry.tabId >= 0) {
      const prev = tabStats[entry.tabId] || { blocked: 0, hostname: entry.hostname };
      tabStats[entry.tabId] = {
        blocked: prev.blocked + countDelta,
        hostname: entry.hostname || prev.hostname,
      };
    }

    await store.set({ tabStats, filteringLog: nextLog });

    if (isBlock) {
      const { stats = structuredClone(DEFAULT_STATS) } = await api.storage.local.get("stats");
      const today = getTodayKey();
      const todayBlocked = stats.todayDate === today ? (stats.todayBlocked || 0) : 0;
      const byCategory = {
        network: stats.byCategory?.network || 0,
        cosmetic: stats.byCategory?.cosmetic || 0,
        scriptlet: stats.byCategory?.scriptlet || 0,
      };
      const cat = entry.status === "blocked" ? "network" : entry.status;
      byCategory[cat] = (byCategory[cat] || 0) + countDelta;

      await api.storage.local.set({
        stats: {
          totalBlocked: (stats.totalBlocked || 0) + countDelta,
          todayBlocked: todayBlocked + countDelta,
          todayDate: today,
          byCategory,
        },
      });
    }

    return entry;
  });
}

/** Reset blocked counter for a tab (e.g. on main-frame navigation). */
export function resetTabStats(tabId, hostname = "") {
  if (typeof tabId !== "number" || tabId < 0) return Promise.resolve();
  return enqueue(async () => {
    const store = getSessionStore();
    const { tabStats = {} } = await store.get("tabStats");
    tabStats[tabId] = { blocked: 0, hostname };
    await store.set({ tabStats });
  });
}

/** Remove closed tab entry from session stats. */
export function removeTabStats(tabId) {
  if (typeof tabId !== "number" || tabId < 0) return Promise.resolve();
  return enqueue(async () => {
    const store = getSessionStore();
    const { tabStats = {} } = await store.get("tabStats");
    if (tabId in tabStats) {
      delete tabStats[tabId];
      await store.set({ tabStats });
    }
  });
}

export async function getTabCount(tabId) {
  const store = getSessionStore();
  const { tabStats = {} } = await store.get("tabStats");
  return tabStats[tabId]?.blocked || 0;
}

export async function getLogEntries() {
  const store = getSessionStore();
  const { filteringLog = [] } = await store.get("filteringLog");
  return filteringLog;
}

export function clearLog() {
  return enqueue(async () => {
    const store = getSessionStore();
    await store.set({ filteringLog: [] });
  });
}

export function resetAllStats() {
  return enqueue(async () => {
    const store = getSessionStore();
    await store.set({ tabStats: {}, filteringLog: [] });
    await api.storage.local.set({
      stats: {
        totalBlocked: 0,
        todayBlocked: 0,
        todayDate: getTodayKey(),
        byCategory: { network: 0, cosmetic: 0, scriptlet: 0 },
      },
    });
  });
}

/** Update extension icon & badge count for a tab. */
export async function updateTabBadge(tabId, settings) {
  if (typeof tabId !== "number" || tabId < 0 || !api.action) return;
  try {
    let tab;
    try {
      tab = await api.tabs.get(tabId);
    } catch {
      return;
    }

    const filterable = isFilterableUrl(tab?.url || "");
    const hostname = filterable ? extractHostname(tab.url) : "";
    const active = filterable ? isSiteProtected(hostname, settings) : Boolean(settings?.enabled);

    try {
      await api.action.setIcon({
        tabId,
        path: active ? ACTIVE_ICONS : PAUSED_ICONS,
      });
    } catch (err) {
      const msg = String(err?.message || err);
      if (!msg.includes("No tab with id") && !msg.includes("Invalid tab ID")) {
        console.warn("MS-AdBlocker: setIcon failed", err);
      }
    }

    const showCount = settings?.ui?.showBadgeCount !== false;
    if (!showCount || !filterable) {
      await api.action.setBadgeText({ tabId, text: "" });
      return;
    }

    const count = await getTabCount(tabId);
    await api.action.setBadgeBackgroundColor({
      tabId,
      color: active ? "#67B279" : "#8E959E",
    });
    if (api.action.setBadgeTextColor) {
      await api.action.setBadgeTextColor({ tabId, color: "#FFFFFF" });
    }
    await api.action.setBadgeText({
      tabId,
      text: active && count > 0 ? formatCount(count) : "",
    });
  } catch {
    // Ignore transient tab-closed errors.
  }
}
