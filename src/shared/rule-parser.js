/**
 * Client-side AdGuard/ABP rule parser & dynamic DNR rule builder.
 * Mirrors scripts/compile_filters.py rules for cross-browser Chrome & Firefox MV3 parity.
 */

import { normalizeDomain } from "./browser-api.js";
import {
  DNR_RANGES,
  SAFE_RESOURCE_TYPES,
  STEALTH_TRACKING_PARAMS,
  SUBRESOURCE_DEFAULT_TYPES,
} from "./constants.js";

const RESOURCE_TYPE_MAP = {
  script: "script",
  image: "image",
  stylesheet: "stylesheet",
  css: "stylesheet",
  xmlhttprequest: "xmlhttprequest",
  xhr: "xmlhttprequest",
  subdocument: "sub_frame",
  sub_frame: "sub_frame",
  frame: "sub_frame",
  media: "media",
  font: "font",
  object: "object",
  "object-subrequest": "object",
  ping: "ping",
  beacon: "ping",
  websocket: "websocket",
  other: "other",
  csp_report: "csp_report",
  document: "main_frame",
  doc: "main_frame",
  main_frame: "main_frame",
  popup: "main_frame",
};

const SUPPORTED_SCRIPTLETS = new Set([
  "set-constant",
  "abort-on-property-read",
  "abort-on-property-write",
  "prevent-window-open",
  "json-prune",
  "remove-attr",
  "remove-class",
  "prevent-setTimeout",
  "prevent-setInterval",
  "youtube-ad-skip",
]);

const UNSUPPORTED_MODIFIERS = new Set([
  "replace",
  "csp",
  "badfilter",
  "stealth",
  "network",
  "jsinject",
  "elemhide",
  "generichide",
  "specifichide",
  "header",
  "cookie",
  "permissions",
  "hls",
  "jsonprune",
  "content",
  "extension",
  "urlblock",
  "empty",
  "mp4",
  "redirect",
  "redirect-rule",
]);

const SIMPLE_PARAM_RE = /^[A-Za-z0-9_.-]+$/;
const PROCEDURAL_TEXT_RE = /^([^:]+):(?:has-text|-abp-contains|contains)\((.+)\)$/;
const UNSUPPORTED_PSEUDO_RE =
  /:(?:has-text|-abp-contains|contains|-abp-properties|xpath|matches-css|upward|remove|style|watch-attr|if|if-not)\b|\[\$[^\]]*\]/;
const SCRIPTLET_AG_RE = /^([^#]*)#%#\/\/scriptlet\((.*)\)\s*$/;
const SCRIPTLET_UBO_RE = /^([^#]*)##\+js\(([^)]*)\)\s*$/;
const COSMETIC_RE = /^([^#]*)(#@?\?#|#@?#)(.+)$/;

function isAscii(str) {
  for (let i = 0; i < str.length; i += 1) {
    if (str.charCodeAt(i) > 127) return false;
  }
  return true;
}

function parseScriptletArgs(raw) {
  const args = [];
  let buf = "";
  let quote = null;
  let escaped = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (escaped) {
      buf += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && quote !== null) {
      escaped = true;
      continue;
    }
    if (quote !== null) {
      if (ch === quote) {
        quote = null;
      } else {
        buf += ch;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === ",") {
      const val = buf.trim();
      if (val || args.length) args.push(val);
      buf = "";
      continue;
    }
    buf += ch;
  }
  const tail = buf.trim();
  if (tail || raw.trim().endsWith(",")) args.push(tail);
  return args;
}

function parseNetworkLine(rawLine, ruleId) {
  let line = rawLine.trim();
  const nonNetworkMarkers = ["#@%#", "#$#", "#@$#", "#$?#", "#@$?#", "$$", "$@$"];
  if (nonNetworkMarkers.some((tok) => line.includes(tok))) {
    return { error: "Unsupported non-network filter syntax" };
  }
  let isException = false;
  if (line.startsWith("@@")) {
    isException = true;
    line = line.slice(2).trim();
  }

  let pattern = line;
  let modStr = "";
  const dollarIdx = line.lastIndexOf("$");
  if (dollarIdx !== -1) {
    pattern = line.slice(0, dollarIdx);
    modStr = line.slice(dollarIdx + 1);
    if (/\s/.test(modStr)) {
      return { error: "Invalid option syntax after $" };
    }
  }

  const includeTypes = new Set();
  const excludeTypes = new Set();
  const initiatorDomains = [];
  const excludedInitiatorDomains = [];
  let domainType = null;
  let isCaseSensitive = false;
  let isImportant = false;
  let hasDocument = false;
  const removeParams = [];

  if (modStr) {
    for (const rawMod of modStr.split(",")) {
      const mod = rawMod.trim();
      if (!mod) continue;
      const negated = mod.startsWith("~");
      const core = negated ? mod.slice(1) : mod;
      const eqIdx = core.indexOf("=");
      const key = (eqIdx === -1 ? core : core.slice(0, eqIdx)).trim().toLowerCase();
      const val = eqIdx === -1 ? "" : core.slice(eqIdx + 1).trim();

      if (UNSUPPORTED_MODIFIERS.has(key)) {
        return { error: `Modifier $${key} is not supported in MV3` };
      }

      if (key === "removeparam") {
        if (isException || negated || !val) {
          return { error: "Invalid $removeparam modifier" };
        }
        if (val.startsWith("/") && val.endsWith("/")) {
          return { error: "Regex $removeparam is not supported" };
        }
        for (const p of val.split("|")) {
          const clean = p.trim();
          if (!SIMPLE_PARAM_RE.test(clean)) {
            return { error: `Invalid query parameter name: ${clean}` };
          }
          if (!removeParams.includes(clean)) removeParams.push(clean);
        }
        continue;
      }

      if (key === "domain") {
        if (negated || !val) return { error: "Invalid $domain modifier" };
        for (const rawD of val.split("|")) {
          const dNeg = rawD.startsWith("~");
          const dNorm = normalizeDomain(dNeg ? rawD.slice(1) : rawD);
          if (!dNorm) return { error: `Invalid domain in $domain: ${rawD}` };
          const target = dNeg ? excludedInitiatorDomains : initiatorDomains;
          if (!target.includes(dNorm)) target.push(dNorm);
        }
        continue;
      }

      if (key === "third-party" || key === "3p") {
        domainType = negated ? "firstParty" : "thirdParty";
        continue;
      }
      if (key === "first-party" || key === "1p") {
        domainType = negated ? "thirdParty" : "firstParty";
        continue;
      }
      if (key === "match-case") {
        isCaseSensitive = !negated;
        continue;
      }
      if (key === "important") {
        if (!negated) isImportant = true;
        continue;
      }
      if (key === "all") {
        if (!negated) {
          for (const t of SAFE_RESOURCE_TYPES) includeTypes.add(t);
        }
        continue;
      }
      if (key === "document" || key === "doc") {
        if (!negated) hasDocument = true;
        continue;
      }
      if (Object.prototype.hasOwnProperty.call(RESOURCE_TYPE_MAP, key)) {
        const mapped = RESOURCE_TYPE_MAP[key];
        if (negated) excludeTypes.add(mapped);
        else includeTypes.add(mapped);
        continue;
      }
      return { error: `Unknown modifier $${key}` };
    }
  }

  let urlFilter = null;
  const trimmedPattern = pattern.trim();
  if (trimmedPattern && trimmedPattern !== "*") {
    if (trimmedPattern.length >= 2 && trimmedPattern.startsWith("/") && trimmedPattern.endsWith("/")) {
      return { error: "Regex URL filters are not supported" };
    }
    if (!isAscii(trimmedPattern)) {
      return { error: "Non-ASCII urlFilter is not supported" };
    }
    if (trimmedPattern.startsWith("||*")) {
      return { error: "Domain anchor cannot be followed by wildcard (||* is unsupported in MV3)" };
    }
    if (trimmedPattern === "|" || trimmedPattern === "||" || trimmedPattern === "|||") {
      return { error: "Incomplete URL anchor in urlFilter" };
    }
    if (/[\s\x00-\x1f\x7f]/.test(trimmedPattern)) {
      return { error: "urlFilter cannot contain whitespace or control characters" };
    }
    urlFilter = trimmedPattern;
  }

  if (removeParams.length > 0) {
    const condition = { resourceTypes: ["main_frame", "sub_frame"] };
    if (urlFilter) condition.urlFilter = urlFilter;
    if (initiatorDomains.length) condition.initiatorDomains = initiatorDomains;
    if (excludedInitiatorDomains.length) condition.excludedInitiatorDomains = excludedInitiatorDomains;
    if (domainType) condition.domainType = domainType;
    if (isCaseSensitive) condition.isUrlFilterCaseSensitive = true;
    return {
      rule: {
        id: ruleId,
        priority: isImportant ? 250 : 120,
        action: {
          type: "redirect",
          redirect: { transform: { queryTransform: { removeParams } } },
        },
        condition,
      },
    };
  }

  if (!urlFilter && initiatorDomains.length === 0) {
    return { error: "Rule is too broad (missing URL pattern or domain)" };
  }

  if (isException && hasDocument) {
    const condition = { resourceTypes: ["main_frame", "sub_frame"] };
    if (urlFilter) condition.urlFilter = urlFilter;
    if (initiatorDomains.length) condition.initiatorDomains = initiatorDomains;
    if (excludedInitiatorDomains.length) condition.excludedInitiatorDomains = excludedInitiatorDomains;
    if (domainType) condition.domainType = domainType;
    return {
      rule: {
        id: ruleId,
        priority: isImportant ? 300 : 150,
        action: { type: "allowAllRequests" },
        condition,
      },
    };
  }

  let resourceTypes;
  if (includeTypes.size > 0) {
    resourceTypes = SAFE_RESOURCE_TYPES.filter((t) => includeTypes.has(t) && !excludeTypes.has(t));
  } else if (excludeTypes.size > 0) {
    resourceTypes = SUBRESOURCE_DEFAULT_TYPES.filter((t) => !excludeTypes.has(t));
  } else {
    resourceTypes = [...SUBRESOURCE_DEFAULT_TYPES];
  }
  if (resourceTypes.length === 0) {
    return { error: "No supported resource types remain" };
  }

  const condition = { resourceTypes };
  if (urlFilter) condition.urlFilter = urlFilter;
  if (initiatorDomains.length) condition.initiatorDomains = initiatorDomains;
  if (excludedInitiatorDomains.length) condition.excludedInitiatorDomains = excludedInitiatorDomains;
  if (domainType) condition.domainType = domainType;
  if (isCaseSensitive) condition.isUrlFilterCaseSensitive = true;

  let priority = 100;
  if (isImportant) priority = 250;
  else if (isException) priority = 150;

  return {
    rule: {
      id: ruleId,
      priority,
      action: { type: isException ? "allow" : "block" },
      condition,
    },
  };
}

/**
 * Parse newline-separated user rules into network DNR rules, cosmetic selectors, and scriptlets.
 */
export function parseUserRules(rawText) {
  const networkRules = [];
  const genericHide = [];
  const genericUnhide = [];
  const domains = {};
  const genericProcedural = [];
  const scriptletRules = [];
  const warnings = [];

  const stats = { total: 0, network: 0, cosmetic: 0, scriptlet: 0, invalid: 0 };
  const lines = String(rawText || "").split(/\r?\n/);
  let nextId = DNR_RANGES.USER_RULES_START;

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const line = lines[i].trim();
    if (!line || line.startsWith("!") || line.startsWith("[")) continue;
    stats.total += 1;

    // Scriptlets
    const scMatch = line.match(SCRIPTLET_AG_RE) || line.match(SCRIPTLET_UBO_RE);
    if (scMatch) {
      const domRaw = scMatch[1].trim();
      const args = parseScriptletArgs(scMatch[2]);
      const name = (args[0] || "").trim().replace(/\.js$/, "");
      if (!name || !SUPPORTED_SCRIPTLETS.has(name)) {
        warnings.push({ line: lineNo, text: line, reason: `Unsupported scriptlet: ${name || "empty"}` });
        stats.invalid += 1;
        continue;
      }
      const incDomains = [];
      let badDomain = false;
      if (domRaw) {
        for (const d of domRaw.split(",")) {
          const clean = normalizeDomain(d);
          if (!clean) {
            badDomain = true;
            break;
          }
          incDomains.push(clean);
        }
      }
      if (badDomain || incDomains.length === 0) {
        warnings.push({ line: lineNo, text: line, reason: "Scriptlet rule requires valid domain(s)" });
        stats.invalid += 1;
        continue;
      }
      for (const d of incDomains) {
        scriptletRules.push({ domain: d, name, args: args.slice(1) });
      }
      stats.scriptlet += 1;
      continue;
    }

    // Cosmetic rules
    const cosMatch = line.match(COSMETIC_RE);
    if (cosMatch) {
      const domRaw = cosMatch[1].trim();
      const sep = cosMatch[2];
      const selector = cosMatch[3].trim();
      const isException = sep === "#@#" || sep === "#@?#";
      const isExtended = sep === "#?#" || sep === "#@?#";

      if (!selector) {
        warnings.push({ line: lineNo, text: line, reason: "Empty CSS selector" });
        stats.invalid += 1;
        continue;
      }

      const incDomains = [];
      let badDomain = false;
      if (domRaw) {
        for (const rawD of domRaw.split(",")) {
          const t = rawD.trim();
          if (!t) continue;
          const clean = normalizeDomain(t.startsWith("~") ? t.slice(1) : t);
          if (!clean) {
            badDomain = true;
            break;
          }
          if (!t.startsWith("~")) incDomains.push(clean);
        }
      }
      if (badDomain) {
        warnings.push({ line: lineNo, text: line, reason: "Invalid domain in cosmetic rule" });
        stats.invalid += 1;
        continue;
      }

      const procMatch = selector.match(PROCEDURAL_TEXT_RE);
      if (procMatch && !isException) {
        const baseSel = procMatch[1].trim();
        let textArg = procMatch[2].trim();
        if (
          (textArg.startsWith('"') && textArg.endsWith('"')) ||
          (textArg.startsWith("'") && textArg.endsWith("'"))
        ) {
          textArg = textArg.slice(1, -1);
        }
        if (!baseSel || !textArg || (textArg.startsWith("/") && textArg.endsWith("/"))) {
          warnings.push({ line: lineNo, text: line, reason: "Unsupported procedural selector" });
          stats.invalid += 1;
          continue;
        }
        const entry = { selector: baseSel, text: textArg };
        if (incDomains.length === 0) {
          genericProcedural.push(entry);
        } else {
          for (const d of incDomains) {
            if (!domains[d]) domains[d] = { hide: [], unhide: [], procedural: [] };
            domains[d].procedural.push(entry);
          }
        }
        stats.cosmetic += 1;
        continue;
      }

      if (isExtended || UNSUPPORTED_PSEUDO_RE.test(selector)) {
        warnings.push({ line: lineNo, text: line, reason: "Unsupported extended cosmetic selector" });
        stats.invalid += 1;
        continue;
      }

      if (incDomains.length === 0) {
        if (isException) genericUnhide.push(selector);
        else genericHide.push(selector);
      } else {
        for (const d of incDomains) {
          if (!domains[d]) domains[d] = { hide: [], unhide: [], procedural: [] };
          if (isException) domains[d].unhide.push(selector);
          else domains[d].hide.push(selector);
        }
      }
      stats.cosmetic += 1;
      continue;
    }

    // Network rule
    if (nextId > DNR_RANGES.USER_RULES_END) {
      warnings.push({ line: lineNo, text: line, reason: "User network rule limit reached" });
      stats.invalid += 1;
      continue;
    }

    const parsed = parseNetworkLine(line, nextId);
    if (parsed.error) {
      warnings.push({ line: lineNo, text: line, reason: parsed.error });
      stats.invalid += 1;
      continue;
    }
    networkRules.push(parsed.rule);
    nextId += 1;
    stats.network += 1;
  }

  return {
    networkRules,
    cosmeticRules: {
      genericHide,
      genericUnhide,
      domains,
      procedural: genericProcedural,
    },
    scriptletRules,
    warnings,
    stats,
  };
}

/** Build the global pause DNR rule (ID 100000, priority 1000). */
export function buildGlobalPauseRule() {
  return {
    id: DNR_RANGES.GLOBAL_PAUSE_ID,
    priority: 1000,
    action: { type: "allowAllRequests" },
    condition: {
      resourceTypes: ["main_frame", "sub_frame"],
    },
  };
}

/** Build a per-site allowlist DNR rule (allowAllRequests, priority 500). */
export function buildAllowlistRule(domain, id) {
  const clean = normalizeDomain(domain);
  if (!clean) return null;
  return {
    id,
    priority: 500,
    action: { type: "allowAllRequests" },
    condition: {
      requestDomains: [clean],
      resourceTypes: ["main_frame", "sub_frame"],
    },
  };
}

/** Build inverted allowlist rule: allow every domain EXCEPT those in allowlist. */
export function buildInvertedAllowlistRule(allowlist) {
  const cleanList = allowlist.map(normalizeDomain).filter(Boolean);
  const condition = {
    resourceTypes: ["main_frame", "sub_frame"],
  };
  if (cleanList.length > 0) {
    condition.excludedRequestDomains = cleanList;
  }
  return {
    id: DNR_RANGES.INVERTED_ALLOWLIST_ID,
    priority: 400,
    action: { type: "allowAllRequests" },
    condition,
  };
}

/** Build Stealth Mode DNR rules (IDs 200001-200004, priority 200). */
export function buildStealthRules(stealth) {
  const cfg = stealth || {};
  const rules = [];

  if (cfg.stripTrackingParams) {
    rules.push({
      id: DNR_RANGES.STEALTH_REMOVE_PARAMS_ID,
      priority: 200,
      action: {
        type: "redirect",
        redirect: {
          transform: {
            queryTransform: {
              removeParams: [...STEALTH_TRACKING_PARAMS],
            },
          },
        },
      },
      condition: {
        resourceTypes: ["main_frame", "sub_frame"],
      },
    });
  }

  if (cfg.hideReferer) {
    rules.push({
      id: DNR_RANGES.STEALTH_HIDE_REFERER_ID,
      priority: 200,
      action: {
        type: "modifyHeaders",
        requestHeaders: [{ header: "referer", operation: "remove" }],
      },
      condition: {
        domainType: "thirdParty",
        resourceTypes: ["script", "image", "xmlhttprequest", "sub_frame", "ping", "media", "other"],
      },
    });
  }

  if (cfg.sendDntGpc) {
    rules.push({
      id: DNR_RANGES.STEALTH_DNT_GPC_ID,
      priority: 200,
      action: {
        type: "modifyHeaders",
        requestHeaders: [
          { header: "DNT", operation: "set", value: "1" },
          { header: "Sec-GPC", operation: "set", value: "1" },
        ],
      },
      condition: {
        resourceTypes: ["main_frame", "sub_frame", "xmlhttprequest", "script"],
      },
    });
  }

  if (cfg.blockPingTrackers) {
    rules.push({
      id: DNR_RANGES.STEALTH_BLOCK_PING_ID,
      priority: 200,
      action: { type: "block" },
      condition: {
        domainType: "thirdParty",
        resourceTypes: ["ping"],
      },
    });
  }

  return rules;
}
