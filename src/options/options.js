import {
  api,
  formatCount,
  hasAllUrlsPermission,
  normalizeDomain,
} from "../shared/browser-api.js";
import { RULESETS } from "../shared/constants.js";
import { parseUserRules } from "../shared/rule-parser.js";

let currentSettings = null;
let currentMetadata = null;
let toastTimer = null;

function showToast(text) {
  const el = document.getElementById("toast");
  el.textContent = text;
  el.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 2500);
}

function applyTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme || "system");
}

function activateTab(tabName) {
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tabName);
  });
  document.querySelectorAll(".panel").forEach((panel) => {
    panel.classList.toggle("hidden", panel.id !== `tab-${tabName}`);
  });
}

function renderGeneral(settings, stats) {
  document.getElementById("globalEnabledToggle").checked = Boolean(settings.enabled);
  document.getElementById("showBadgeToggle").checked = settings.ui?.showBadgeCount !== false;
  document.getElementById("themeSelect").value = settings.ui?.theme || "system";

  document.getElementById("statTotal").textContent = formatCount(stats?.totalBlocked || 0);
  document.getElementById("statToday").textContent = formatCount(stats?.todayBlocked || 0);
  document.getElementById("statNetwork").textContent = formatCount(stats?.byCategory?.network || 0);
  document.getElementById("statCosmetic").textContent = formatCount(
    (stats?.byCategory?.cosmetic || 0) + (stats?.byCategory?.scriptlet || 0)
  );
}

function renderFilters(settings, metadata) {
  const container = document.getElementById("filtersContainer");
  container.textContent = "";

  const metaById = new Map();
  for (const rs of metadata?.rulesets || []) {
    metaById.set(rs.id, rs);
  }

  const enabledSet = new Set(settings.enabledFilters || []);
  const groups = new Map();
  for (const spec of RULESETS) {
    if (!groups.has(spec.group)) groups.set(spec.group, []);
    groups.get(spec.group).push(spec);
  }

  for (const [groupName, specs] of groups.entries()) {
    const groupWrap = document.createElement("div");
    const heading = document.createElement("div");
    heading.className = "filter-group-title";
    heading.textContent = groupName;
    groupWrap.appendChild(heading);

    const card = document.createElement("div");
    card.className = "card";

    for (const spec of specs) {
      const m = metaById.get(spec.id);
      const row = document.createElement("div");
      row.className = "setting-row";

      const info = document.createElement("div");
      const title = document.createElement("div");
      title.className = "setting-title";
      title.textContent = spec.name;
      const desc = document.createElement("div");
      desc.className = "setting-desc";
      desc.textContent = spec.description;

      const meta = document.createElement("div");
      meta.className = "filter-meta";

      const netPill = document.createElement("span");
      netPill.className = "badge-pill pill-green";
      netPill.textContent = `${(m?.networkRuleCount || 0).toLocaleString()} network rules`;
      meta.appendChild(netPill);

      const cosCount = (m?.cosmeticGenericCount || 0) + (m?.cosmeticDomainCount || 0);
      if (cosCount > 0) {
        const cosPill = document.createElement("span");
        cosPill.className = "badge-pill pill-grey";
        cosPill.textContent = `${cosCount.toLocaleString()} cosmetic`;
        meta.appendChild(cosPill);
      }

      if (m?.version) {
        const verPill = document.createElement("span");
        verPill.className = "badge-pill pill-grey";
        verPill.textContent = `v${m.version}`;
        meta.appendChild(verPill);
      }

      info.append(title, desc, meta);

      const label = document.createElement("label");
      label.className = "switch";
      const input = document.createElement("input");
      input.type = "checkbox";
      input.checked = enabledSet.has(spec.id);
      input.dataset.rulesetId = spec.id;
      input.addEventListener("change", async () => {
        const res = await api.runtime.sendMessage({
          type: "TOGGLE_FILTER",
          rulesetId: spec.id,
          enabled: input.checked,
        });
        if (res?.ok) {
          currentSettings = res.settings;
          renderAbout(currentSettings, currentMetadata);
          showToast(`${spec.name} ${input.checked ? "enabled" : "disabled"}`);
        }
      });
      const track = document.createElement("span");
      track.className = "switch-track";
      label.append(input, track);

      row.append(info, label);
      card.appendChild(row);
    }

    groupWrap.appendChild(card);
    container.appendChild(groupWrap);
  }
}

function renderStealth(settings) {
  const s = settings.stealth || {};
  document.getElementById("stealthParamsToggle").checked = Boolean(s.stripTrackingParams);
  document.getElementById("stealthRefererToggle").checked = Boolean(s.hideReferer);
  document.getElementById("stealthDntToggle").checked = Boolean(s.sendDntGpc);
  document.getElementById("stealthPingToggle").checked = Boolean(s.blockPingTrackers);
}

function renderAllowlist(settings) {
  document.getElementById("invertAllowlistToggle").checked = Boolean(settings.allowlistInverted);
  const container = document.getElementById("allowlistContainer");
  container.textContent = "";

  const list = Array.isArray(settings.allowlist) ? settings.allowlist : [];
  if (list.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = settings.allowlistInverted
      ? "No domains listed — protection is currently paused everywhere."
      : "No allowlisted domains yet.";
    container.appendChild(empty);
    return;
  }

  for (const domain of list) {
    const row = document.createElement("div");
    row.className = "setting-row";
    const name = document.createElement("code");
    name.textContent = domain;
    const delBtn = document.createElement("button");
    delBtn.className = "btn btn-sm btn-danger";
    delBtn.textContent = "Remove";
    delBtn.addEventListener("click", async () => {
      const next = list.filter((d) => d !== domain);
      const res = await api.runtime.sendMessage({
        type: "UPDATE_ALLOWLIST",
        allowlist: next,
      });
      if (res?.ok) {
        currentSettings = res.settings;
        renderAllowlist(currentSettings);
        showToast(`Removed ${domain} from allowlist`);
      }
    });
    row.append(name, delBtn);
    container.appendChild(row);
  }
}

function renderUserRulesPreview(text) {
  const parsed = parseUserRules(text);
  const summary = document.getElementById("userRulesSummary");
  summary.textContent =
    `${parsed.stats.network} network · ${parsed.stats.cosmetic} cosmetic · ` +
    `${parsed.stats.scriptlet} scriptlet · ${parsed.stats.invalid} warnings`;

  const warnBox = document.getElementById("userRulesWarnings");
  warnBox.textContent = "";
  if (parsed.warnings.length === 0) {
    warnBox.classList.add("hidden");
    return;
  }
  warnBox.classList.remove("hidden");
  for (const w of parsed.warnings.slice(0, 12)) {
    const item = document.createElement("div");
    item.className = "warning-item";
    item.textContent = `Line ${w.line}: ${w.reason} (${w.text})`;
    warnBox.appendChild(item);
  }
}

function renderAbout(settings, metadata) {
  const manifest = api.runtime.getManifest();
  document.getElementById("aboutVersion").textContent = manifest.version || "1.0.0";
  document.getElementById("aboutCompiledAt").textContent = metadata?.compiledAt
    ? new Date(metadata.compiledAt).toLocaleString()
    : "—";

  const enabledSet = new Set(settings.enabledFilters || []);
  let activeCount = 0;
  for (const rs of metadata?.rulesets || []) {
    if (enabledSet.has(rs.id)) activeCount += rs.networkRuleCount || 0;
  }
  document.getElementById("aboutRuleCount").textContent = activeCount.toLocaleString();
}

async function loadAll() {
  const granted = await hasAllUrlsPermission();
  document.getElementById("permBanner").classList.toggle("hidden", granted);

  const res = await api.runtime.sendMessage({ type: "GET_METADATA" });
  if (!res?.ok) return;
  currentSettings = res.settings;
  currentMetadata = res.metadata;

  applyTheme(currentSettings.ui?.theme);
  renderGeneral(currentSettings, res.stats);
  renderFilters(currentSettings, currentMetadata);
  renderStealth(currentSettings);
  renderAllowlist(currentSettings);
  document.getElementById("userRulesInput").value = currentSettings.userRules || "";
  renderUserRulesPreview(currentSettings.userRules || "");
  renderAbout(currentSettings, currentMetadata);
}

// Navigation
document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => activateTab(btn.dataset.tab));
});

document.getElementById("openLogBtn").addEventListener("click", async () => {
  await api.tabs.create({ url: api.runtime.getURL("log/log.html") });
});

// Synchronous permission request (preserves Firefox user gesture)
document.getElementById("grantPermBtn").addEventListener("click", () => {
  api.permissions.request({ origins: ["<all_urls>"] }).then((granted) => {
    if (granted) {
      document.getElementById("permBanner").classList.add("hidden");
      showToast("All-sites permission granted!");
      loadAll();
    }
  });
});

// General controls
document.getElementById("globalEnabledToggle").addEventListener("change", async (e) => {
  const res = await api.runtime.sendMessage({
    type: "TOGGLE_GLOBAL",
    enabled: e.target.checked,
  });
  if (res?.ok) {
    currentSettings = res.settings;
    showToast(e.target.checked ? "Protection enabled" : "Protection paused globally");
  }
});

document.getElementById("showBadgeToggle").addEventListener("change", async (e) => {
  const res = await api.runtime.sendMessage({
    type: "UPDATE_UI_PREFS",
    ui: { showBadgeCount: e.target.checked },
  });
  if (res?.ok) {
    currentSettings = res.settings;
    showToast("Badge preference saved");
  }
});

document.getElementById("themeSelect").addEventListener("change", async (e) => {
  const theme = e.target.value;
  applyTheme(theme);
  const res = await api.runtime.sendMessage({
    type: "UPDATE_UI_PREFS",
    ui: { theme },
  });
  if (res?.ok) {
    currentSettings = res.settings;
    showToast(`Theme set to ${theme}`);
  }
});

document.getElementById("resetStatsBtn").addEventListener("click", async () => {
  const res = await api.runtime.sendMessage({ type: "RESET_STATS" });
  if (res?.ok) {
    renderGeneral(currentSettings, res.stats);
    showToast("Statistics reset");
  }
});

document.getElementById("exportBtn").addEventListener("click", async () => {
  const res = await api.runtime.sendMessage({ type: "EXPORT_SETTINGS" });
  if (!res?.ok) return;
  const blob = new Blob([JSON.stringify(res.payload, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "ms-adblocker-settings.json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  showToast("Settings exported");
});

document.getElementById("importBtn").addEventListener("click", () => {
  document.getElementById("importFile").click();
});

document.getElementById("importFile").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  try {
    const parsed = JSON.parse(await file.text());
    const res = await api.runtime.sendMessage({
      type: "IMPORT_SETTINGS",
      payload: parsed,
    });
    if (res?.ok) {
      await loadAll();
      showToast("Settings imported");
    } else {
      showToast(res?.error || "Import failed");
    }
  } catch {
    showToast("Invalid JSON file");
  }
  e.target.value = "";
});

// Stealth controls
const bindStealth = (id, key) => {
  document.getElementById(id).addEventListener("change", async (e) => {
    const res = await api.runtime.sendMessage({
      type: "UPDATE_STEALTH",
      stealth: { [key]: e.target.checked },
    });
    if (res?.ok) {
      currentSettings = res.settings;
      showToast("Stealth settings updated");
    }
  });
};
bindStealth("stealthParamsToggle", "stripTrackingParams");
bindStealth("stealthRefererToggle", "hideReferer");
bindStealth("stealthDntToggle", "sendDntGpc");
bindStealth("stealthPingToggle", "blockPingTrackers");

// Allowlist controls
document.getElementById("invertAllowlistToggle").addEventListener("change", async (e) => {
  const res = await api.runtime.sendMessage({
    type: "UPDATE_ALLOWLIST",
    allowlistInverted: e.target.checked,
  });
  if (res?.ok) {
    currentSettings = res.settings;
    renderAllowlist(currentSettings);
    showToast(e.target.checked ? "Inverted allowlist enabled" : "Normal allowlist enabled");
  }
});

document.getElementById("allowlistForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const input = document.getElementById("allowlistInput");
  const domain = normalizeDomain(input.value);
  if (!domain) {
    showToast("Please enter a valid domain name");
    return;
  }
  const existing = currentSettings?.allowlist || [];
  if (existing.includes(domain)) {
    showToast(`${domain} is already listed`);
    return;
  }
  const res = await api.runtime.sendMessage({
    type: "UPDATE_ALLOWLIST",
    allowlist: [...existing, domain],
  });
  if (res?.ok) {
    currentSettings = res.settings;
    input.value = "";
    renderAllowlist(currentSettings);
    showToast(`Added ${domain}`);
  }
});

// User rules controls
const rulesEditor = document.getElementById("userRulesInput");
rulesEditor.addEventListener("input", () => renderUserRulesPreview(rulesEditor.value));

document.getElementById("saveUserRulesBtn").addEventListener("click", async () => {
  const res = await api.runtime.sendMessage({
    type: "SAVE_USER_RULES",
    userRules: rulesEditor.value,
  });
  if (res?.ok) {
    currentSettings = res.settings;
    renderUserRulesPreview(rulesEditor.value);
    showToast(`Saved ${res.stats.network + res.stats.cosmetic + res.stats.scriptlet} user rules`);
  } else {
    showToast(res?.error || "Failed to save rules");
  }
});

document.getElementById("clearUserRulesBtn").addEventListener("click", async () => {
  rulesEditor.value = "";
  const res = await api.runtime.sendMessage({
    type: "SAVE_USER_RULES",
    userRules: "",
  });
  if (res?.ok) {
    currentSettings = res.settings;
    renderUserRulesPreview("");
    showToast("User rules cleared");
  }
});

loadAll();
