/**
 * DNR static ruleset manager, dynamic rule synchronizer, MAIN-world scriptlet
 * registrar, and read-only cosmetic/scriptlet bundle loader.
 */

import {
  api,
  domainMatches,
  getDomainCandidates,
  isSiteProtected,
  normalizeDomain,
} from "../shared/browser-api.js";
import {
  DNR_RANGES,
  RULESETS,
  SCRIPTLETS_SCRIPT_ID,
} from "../shared/constants.js";
import {
  buildAllowlistRule,
  buildGlobalPauseRule,
  buildInvertedAllowlistRule,
  buildStealthRules,
  parseUserRules,
} from "../shared/rule-parser.js";

const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

// Read-only static asset cache (rebuilt automatically on SW wake).
const cosmeticAssetCache = new Map();
let scriptletAssetCache = null;
let metadataCache = null;

async function loadJsonAsset(relativePath) {
  const url = api.runtime.getURL(relativePath);
  const resp = await fetch(url);
  if (!resp.ok) {
    throw new Error(`Failed to load ${relativePath}: HTTP ${resp.status}`);
  }
  return await resp.json();
}

export async function getRulesMetadata() {
  if (metadataCache) return metadataCache;
  try {
    metadataCache = await loadJsonAsset("rules/metadata.json");
  } catch (err) {
    console.warn("MS-AdBlocker: metadata.json unavailable", err);
    metadataCache = { compiledAt: "", rulesets: [], totalEnabledStaticRules: 0 };
  }
  return metadataCache;
}

async function getCosmeticAsset(rulesetId) {
  if (cosmeticAssetCache.has(rulesetId)) {
    return cosmeticAssetCache.get(rulesetId);
  }
  try {
    const data = await loadJsonAsset(`rules/cosmetic_${rulesetId}.json`);
    cosmeticAssetCache.set(rulesetId, data);
    return data;
  } catch {
    const empty = { generic: [], domains: {} };
    cosmeticAssetCache.set(rulesetId, empty);
    return empty;
  }
}

async function getScriptletAsset() {
  if (scriptletAssetCache) return scriptletAssetCache;
  try {
    scriptletAssetCache = await loadJsonAsset("rules/scriptlet-rules.json");
  } catch {
    scriptletAssetCache = { domains: {} };
  }
  return scriptletAssetCache;
}

/** Enable/disable static DNR rulesets to match settings.enabledFilters. */
export async function syncStaticRulesets(enabledFilters) {
  const enabledSet = new Set(Array.isArray(enabledFilters) ? enabledFilters : []);
  const allIds = RULESETS.map((r) => r.id);
  const enableRulesetIds = allIds.filter((id) => enabledSet.has(id));
  const disableRulesetIds = allIds.filter((id) => !enabledSet.has(id));
  try {
    await api.declarativeNetRequest.updateEnabledRulesets({
      enableRulesetIds,
      disableRulesetIds,
    });
  } catch (err) {
    console.error("MS-AdBlocker: updateEnabledRulesets failed", err);
  }
}

/** Atomically replace all dynamic DNR rules to match current settings. */
export async function syncDynamicRules(settings) {
  const addRules = [];

  if (!settings.enabled) {
    addRules.push(buildGlobalPauseRule());
  } else {
    const allowlist = (Array.isArray(settings.allowlist) ? settings.allowlist : [])
      .map(normalizeDomain)
      .filter(Boolean);

    if (settings.allowlistInverted) {
      addRules.push(buildInvertedAllowlistRule(allowlist));
    } else {
      let nextAllowId = DNR_RANGES.ALLOWLIST_START;
      for (const domain of allowlist) {
        if (nextAllowId > DNR_RANGES.ALLOWLIST_END) break;
        const rule = buildAllowlistRule(domain, nextAllowId);
        if (rule) {
          addRules.push(rule);
          nextAllowId += 1;
        }
      }
    }

    // Stealth rules
    const stealthRules = buildStealthRules(settings.stealth);
    for (const r of stealthRules) {
      addRules.push(r);
    }

    // User custom network rules
    const parsedUser = parseUserRules(settings.userRules || "");
    for (const r of parsedUser.networkRules) {
      addRules.push(r);
    }
  }

  try {
    const existing = await api.declarativeNetRequest.getDynamicRules();
    const removeRuleIds = existing.map((r) => r.id);
    await api.declarativeNetRequest.updateDynamicRules({
      removeRuleIds,
      addRules,
    });
    return { ok: true, count: addRules.length };
  } catch (err) {
    console.error("MS-AdBlocker: updateDynamicRules failed", err);
    return { ok: false, error: String(err?.message || err) };
  }
}

function domainToExcludeMatches(domain) {
  const clean = normalizeDomain(domain);
  if (!clean) return [];
  if (clean === "localhost" || IPV4_RE.test(clean)) {
    return [`*://${clean}/*`];
  }
  return [`*://${clean}/*`, `*://*.${clean}/*`];
}

/** Register/unregister MAIN-world scriptlet runner respecting pause & allowlist. */
export async function syncMainWorldScriptlets(settings) {
  if (!api.scripting?.registerContentScripts) return;
  try {
    await api.scripting.unregisterContentScripts({ ids: [SCRIPTLETS_SCRIPT_ID] });
  } catch {
    // Script was not previously registered — safe to ignore.
  }

  if (!settings.enabled) return;

  const allowlist = (Array.isArray(settings.allowlist) ? settings.allowlist : [])
    .map(normalizeDomain)
    .filter(Boolean);

  let matches = ["http://*/*", "https://*/*"];
  let excludeMatches = [];

  if (settings.allowlistInverted) {
    if (allowlist.length === 0) return;
    matches = allowlist.flatMap(domainToExcludeMatches);
  } else {
    excludeMatches = allowlist.flatMap(domainToExcludeMatches);
  }

  const registration = {
    id: SCRIPTLETS_SCRIPT_ID,
    matches,
    js: ["content/scriptlets-main.js"],
    runAt: "document_start",
    allFrames: true,
    world: "MAIN",
    persistAcrossSessions: true,
  };
  if (excludeMatches.length > 0) {
    registration.excludeMatches = excludeMatches;
  }

  try {
    await api.scripting.registerContentScripts([registration]);
  } catch (err) {
    // Firefox MV3 may reject before host permissions are granted — log gently.
    console.warn("MS-AdBlocker: registerContentScripts deferred", err?.message || err);
  }
}

/** Full sync of static rulesets, dynamic rules, and MAIN-world scriptlets. */
export async function syncAllRules(settings) {
  await syncStaticRulesets(settings.enabledFilters);
  const dynResult = await syncDynamicRules(settings);
  await syncMainWorldScriptlets(settings);
  return dynResult;
}

/**
 * Assemble effective cosmetic selectors, procedural rules, and scriptlet directives
 * for a given hostname under the user's current settings.
 */
export async function getCosmeticBundleForHost(hostname, settings) {
  if (!isSiteProtected(hostname, settings)) {
    return {
      paused: true,
      selectors: [],
      procedural: [],
      scriptlets: [],
    };
  }

  const candidates = getDomainCandidates(hostname);
  const hideSet = new Set();
  const unhideSet = new Set();
  const procedural = [];
  const proceduralSeen = new Set();
  const scriptlets = [];
  const scriptletSeen = new Set();

  const enabledFilters = Array.isArray(settings.enabledFilters)
    ? settings.enabledFilters
    : [];

  for (const rsId of enabledFilters) {
    const bundle = await getCosmeticAsset(rsId);
    if (Array.isArray(bundle.generic)) {
      for (const sel of bundle.generic) {
        hideSet.add(sel);
      }
    }
    const domMap = bundle.domains || {};
    for (const cand of candidates) {
      const entry = domMap[cand];
      if (!entry) continue;
      if (Array.isArray(entry.hide)) {
        for (const sel of entry.hide) hideSet.add(sel);
      }
      if (Array.isArray(entry.unhide)) {
        for (const sel of entry.unhide) unhideSet.add(sel);
      }
      if (Array.isArray(entry.procedural)) {
        for (const pr of entry.procedural) {
          const key = `${pr.selector}::${pr.text}`;
          if (!proceduralSeen.has(key)) {
            proceduralSeen.add(key);
            procedural.push(pr);
          }
        }
      }
    }
  }

  // Merge user cosmetic & scriptlet rules
  const parsedUser = parseUserRules(settings.userRules || "");
  for (const sel of parsedUser.cosmeticRules.genericHide) hideSet.add(sel);
  for (const sel of parsedUser.cosmeticRules.genericUnhide) unhideSet.add(sel);
  for (const pr of parsedUser.cosmeticRules.procedural) {
    const key = `${pr.selector}::${pr.text}`;
    if (!proceduralSeen.has(key)) {
      proceduralSeen.add(key);
      procedural.push(pr);
    }
  }
  for (const cand of candidates) {
    const entry = parsedUser.cosmeticRules.domains[cand];
    if (!entry) continue;
    for (const sel of entry.hide) hideSet.add(sel);
    for (const sel of entry.unhide) unhideSet.add(sel);
    for (const pr of entry.procedural) {
      const key = `${pr.selector}::${pr.text}`;
      if (!proceduralSeen.has(key)) {
        proceduralSeen.add(key);
        procedural.push(pr);
      }
    }
  }

  // Remove #@#-excepted selectors
  for (const sel of unhideSet) {
    hideSet.delete(sel);
  }

  // Gather scriptlet directives
  const scAsset = await getScriptletAsset();
  const scDomains = scAsset?.domains || {};
  const addScriptlet = (item) => {
    if (!item || !item.name) return;
    const key = `${item.name}::${JSON.stringify(item.args || [])}`;
    if (!scriptletSeen.has(key)) {
      scriptletSeen.add(key);
      scriptlets.push({ name: item.name, args: item.args || [] });
    }
  };

  if (Array.isArray(scDomains["*"])) {
    for (const item of scDomains["*"]) addScriptlet(item);
  }
  for (const cand of candidates) {
    if (Array.isArray(scDomains[cand])) {
      for (const item of scDomains[cand]) addScriptlet(item);
    }
  }
  for (const item of parsedUser.scriptletRules) {
    if (domainMatches(hostname, item.domain)) addScriptlet(item);
  }

  return {
    paused: false,
    selectors: Array.from(hideSet),
    procedural,
    scriptlets,
  };
}
