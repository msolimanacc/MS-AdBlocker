/**
 * Shared constants, default settings, DNR dynamic rule ID partitions, and ruleset specs.
 */

export const RULESETS = [
  {
    id: "ruleset_ads",
    name: "AdGuard Base & Mobile Ads",
    group: "Ad Blocking",
    description: "Blocks banner ads, popups, video ads, and mobile ad networks.",
    defaultEnabled: true,
  },
  {
    id: "ruleset_privacy",
    name: "AdGuard Tracking & URL Tracking",
    group: "Privacy",
    description: "Blocks online trackers, analytics scripts, and strips URL tracking parameters.",
    defaultEnabled: true,
  },
  {
    id: "ruleset_annoyances",
    name: "AdGuard Annoyances",
    group: "Annoyances",
    description: "Hides cookie notices, newsletter popups, app banners, and floating widgets.",
    defaultEnabled: true,
  },
  {
    id: "ruleset_security",
    name: "Malicious & Phishing Protection",
    group: "Security",
    description: "Blocks known malware, cryptojacking, scam, and phishing domains.",
    defaultEnabled: true,
  },
  {
    id: "ruleset_social",
    name: "AdGuard Social Media",
    group: "Social Widgets",
    description: "Blocks social media share widgets, like buttons, and embedded trackers.",
    defaultEnabled: false,
  },
];

export const DNR_RANGES = {
  GLOBAL_PAUSE_ID: 100000,
  ALLOWLIST_START: 100001,
  ALLOWLIST_END: 149999,
  INVERTED_ALLOWLIST_ID: 150000,
  STEALTH_REMOVE_PARAMS_ID: 200001,
  STEALTH_HIDE_REFERER_ID: 200002,
  STEALTH_DNT_GPC_ID: 200003,
  STEALTH_BLOCK_PING_ID: 200004,
  USER_RULES_START: 300000,
  USER_RULES_END: 329999,
};

export const SAFE_RESOURCE_TYPES = [
  "main_frame",
  "sub_frame",
  "stylesheet",
  "script",
  "image",
  "font",
  "object",
  "xmlhttprequest",
  "ping",
  "csp_report",
  "media",
  "websocket",
  "other",
];

export const SUBRESOURCE_DEFAULT_TYPES = SAFE_RESOURCE_TYPES.filter(
  (t) => t !== "main_frame"
);

export const STEALTH_TRACKING_PARAMS = [
  "utm_source",
  "utm_medium",
  "utm_campaign",
  "utm_term",
  "utm_content",
  "utm_id",
  "fbclid",
  "gclid",
  "dclid",
  "gbraid",
  "wbraid",
  "msclkid",
  "yclid",
  "mc_cid",
  "mc_eid",
  "igshid",
  "_ga",
  "_gl",
  "ref_src",
  "spm",
  "si",
];

export const MAX_LOG_ENTRIES = 500;
export const PAUSE_ALARM_NAME = "ms-adblocker-resume";
export const SCRIPTLETS_SCRIPT_ID = "ms-scriptlets-main";

export const DEFAULT_SETTINGS = {
  enabled: true,
  pauseUntil: null,
  enabledFilters: RULESETS.filter((r) => r.defaultEnabled).map((r) => r.id),
  allowlist: [],
  allowlistInverted: false,
  userRules: "",
  stealth: {
    stripTrackingParams: true,
    hideReferer: false,
    sendDntGpc: true,
    blockPingTrackers: true,
  },
  ui: {
    theme: "system",
    showBadgeCount: true,
  },
};

export const DEFAULT_STATS = {
  totalBlocked: 0,
  todayBlocked: 0,
  todayDate: "",
  byCategory: {
    network: 0,
    cosmetic: 0,
    scriptlet: 0,
  },
};
