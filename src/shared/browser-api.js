/**
 * Cross-browser WebExtension API shim and URL/domain helpers.
 * Works identically on Chromium (Chrome/Edge/Brave/Opera) and Firefox MV3.
 */

export const api = globalThis.browser ?? globalThis.chrome;

export const isFirefox =
  typeof globalThis.browser !== "undefined" &&
  typeof globalThis.browser?.runtime?.getBrowserInfo === "function";

const DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$/;
const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

/** Extract lowercase hostname from a URL string, or "" if invalid. */
export function extractHostname(url) {
  if (!url || typeof url !== "string") return "";
  try {
    return new URL(url).hostname.toLowerCase().replace(/\.+$/, "");
  } catch {
    return "";
  }
}

/** Return true only for http/https URLs that can be filtered. */
export function isFilterableUrl(url) {
  if (!url || typeof url !== "string") return false;
  try {
    const proto = new URL(url).protocol;
    return proto === "http:" || proto === "https:";
  } catch {
    return false;
  }
}

/**
 * Normalize a user-provided domain, URL, or host into a valid lowercase hostname.
 * Supports standard domains, "localhost", and IPv4 addresses.
 */
export function normalizeDomain(input) {
  if (!input || typeof input !== "string") return null;
  let value = input.trim().toLowerCase();
  if (!value) return null;

  if (value.includes("://")) {
    try {
      value = new URL(value).hostname.toLowerCase();
    } catch {
      return null;
    }
  } else {
    value = value.split("/")[0].split("?")[0].split("#")[0];
    if (value.includes(":") && !value.startsWith("[")) {
      value = value.split(":")[0];
    }
  }

  value = value.replace(/^\.+|\.+$/g, "");
  if (!value || value.includes("*") || /\s/.test(value)) return null;
  if (value === "localhost" || IPV4_RE.test(value) || DOMAIN_RE.test(value)) {
    return value;
  }
  return null;
}

/** Return true if hostname matches ruleDomain exactly or as a subdomain. */
export function domainMatches(hostname, ruleDomain) {
  const h = (hostname || "").toLowerCase().replace(/\.+$/, "");
  const r = (ruleDomain || "").toLowerCase().replace(/\.+$/, "");
  if (!h || !r) return false;
  if (r === "*") return true;
  if (h === r) return true;
  return h.endsWith(`.${r}`);
}

/**
 * Return candidate hostnames from most specific to least specific.
 * e.g. "sub.news.example.com" -> ["sub.news.example.com", "news.example.com", "example.com"]
 */
export function getDomainCandidates(hostname) {
  const h = (hostname || "").toLowerCase().replace(/\.+$/, "");
  if (!h) return [];
  if (h === "localhost" || IPV4_RE.test(h)) return [h];
  const parts = h.split(".");
  if (parts.length < 2) return [h];
  const out = [];
  for (let i = 0; i <= parts.length - 2; i += 1) {
    out.push(parts.slice(i).join("."));
  }
  return out;
}

/** Format large integers cleanly for UI cards (e.g. 12450 -> "12.5K"). */
export function formatCount(n) {
  const num = Number(n) || 0;
  if (num < 1000) return String(num);
  if (num < 1000000) return `${(num / 1000).toFixed(num < 10000 ? 1 : 0)}K`;
  return `${(num / 1000000).toFixed(1)}M`;
}

/** Return today's date string in YYYY-MM-DD (local time). */
export function getTodayKey() {
  const d = new Date();
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${d.getFullYear()}-${m}-${day}`;
}

/** Safely query the active tab in the current window. */
export async function getActiveTab() {
  try {
    const tabs = await api.tabs.query({ active: true, currentWindow: true });
    return tabs?.[0] ?? null;
  } catch {
    return null;
  }
}

/** Safely send a message to a tab's content script, returning null on failure. */
export async function sendTabMessageSafe(tabId, message) {
  if (typeof tabId !== "number" || tabId < 0) return null;
  try {
    return await api.tabs.sendMessage(tabId, message);
  } catch {
    return null;
  }
}

/** Check whether host access to <all_urls> is currently granted. */
export async function hasAllUrlsPermission() {
  try {
    return await api.permissions.contains({ origins: ["<all_urls>"] });
  } catch {
    return true;
  }
}

/** Determine whether filtering is active for a given hostname under current settings. */
export function isSiteProtected(hostname, settings) {
  if (!settings || !settings.enabled) return false;
  const host = (hostname || "").toLowerCase().replace(/\.+$/, "");
  if (!host) return true;
  const list = Array.isArray(settings.allowlist) ? settings.allowlist : [];
  const listed = list.some((entry) => domainMatches(host, entry));
  return settings.allowlistInverted ? listed : !listed;
}
