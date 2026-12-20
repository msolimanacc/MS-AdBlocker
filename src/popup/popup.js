import { api, formatCount, hasAllUrlsPermission } from "../shared/browser-api.js";

const CHECK_PATH = "M22 33l7 7 14-15";
const PAUSE_PATH = "M25 22v20M39 22v20";

const state = {
  tabId: null,
  hostname: "",
  filterable: false,
  globalEnabled: true,
  siteProtected: true,
  needsReload: false,
};

const els = {
  permBanner: document.getElementById("permBanner"),
  grantPermBtn: document.getElementById("grantPermBtn"),
  globalPauseBtn: document.getElementById("globalPauseBtn"),
  openSettingsTopBtn: document.getElementById("openSettingsTopBtn"),
  siteHost: document.getElementById("siteHost"),
  shieldToggle: document.getElementById("shieldToggle"),
  shieldGlyph: document.getElementById("shieldGlyph"),
  statusText: document.getElementById("statusText"),
  reloadBanner: document.getElementById("reloadBanner"),
  reloadPageBtn: document.getElementById("reloadPageBtn"),
  pageBlocked: document.getElementById("pageBlocked"),
  totalBlocked: document.getElementById("totalBlocked"),
  pickerBtn: document.getElementById("pickerBtn"),
  logBtn: document.getElementById("logBtn"),
  pauseTempBtn: document.getElementById("pauseTempBtn"),
  pauseTempLabel: document.getElementById("pauseTempLabel"),
  optionsBtn: document.getElementById("optionsBtn"),
};

function applyTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme || "system");
}

function render(res) {
  if (!res?.ok) return;
  const { settings, stats, tab, siteProtected, tabBlocked } = res;
  applyTheme(settings?.ui?.theme);

  state.tabId = tab?.id ?? null;
  state.hostname = tab?.hostname || "";
  state.filterable = Boolean(tab?.filterable);
  state.globalEnabled = Boolean(settings?.enabled);
  state.siteProtected = Boolean(siteProtected);

  els.pageBlocked.textContent = formatCount(tabBlocked || 0);
  els.totalBlocked.textContent = formatCount(stats?.totalBlocked || 0);
  els.globalPauseBtn.classList.toggle("paused", !state.globalEnabled);

  if (!state.filterable) {
    els.siteHost.textContent = "Browser page";
    els.shieldToggle.classList.toggle("active", state.globalEnabled);
    els.shieldToggle.disabled = true;
    els.shieldGlyph.setAttribute("d", state.globalEnabled ? CHECK_PATH : PAUSE_PATH);
    els.statusText.textContent = state.globalEnabled
      ? "Global protection active"
      : "Protection is paused globally";
    els.statusText.classList.toggle("active", state.globalEnabled);
    els.pickerBtn.disabled = true;
  } else {
    els.siteHost.textContent = state.hostname;
    els.shieldToggle.disabled = false;
    els.shieldToggle.classList.toggle("active", state.siteProtected);
    els.shieldGlyph.setAttribute("d", state.siteProtected ? CHECK_PATH : PAUSE_PATH);
    if (!state.globalEnabled) {
      els.statusText.textContent = "Protection is paused globally";
      els.statusText.classList.remove("active");
    } else if (state.siteProtected) {
      els.statusText.textContent = "Protection is enabled on this site";
      els.statusText.classList.add("active");
    } else {
      els.statusText.textContent = "Protection is paused on this site";
      els.statusText.classList.remove("active");
    }
    els.pickerBtn.disabled = !state.siteProtected;
  }

  els.pauseTempLabel.textContent = state.globalEnabled
    ? "Pause for 30 seconds"
    : "Resume protection now";
  els.reloadBanner.classList.toggle("hidden", !state.needsReload);
}

async function refresh() {
  const granted = await hasAllUrlsPermission();
  els.permBanner.classList.toggle("hidden", granted);
  const res = await api.runtime.sendMessage({ type: "GET_POPUP_STATE" });
  render(res);
}

// IMPORTANT: No await before api.permissions.request() so Firefox MV3 keeps user gesture!
els.grantPermBtn.addEventListener("click", () => {
  api.permissions.request({ origins: ["<all_urls>"] }).then((granted) => {
    if (granted) {
      els.permBanner.classList.add("hidden");
      refresh();
    }
  });
});

els.shieldToggle.addEventListener("click", async () => {
  if (!state.filterable) return;
  if (!state.globalEnabled) {
    await api.runtime.sendMessage({ type: "TOGGLE_GLOBAL", enabled: true });
  } else {
    await api.runtime.sendMessage({
      type: "TOGGLE_SITE_ALLOWLIST",
      hostname: state.hostname,
    });
  }
  state.needsReload = true;
  await refresh();
});

els.globalPauseBtn.addEventListener("click", async () => {
  await api.runtime.sendMessage({
    type: "TOGGLE_GLOBAL",
    enabled: !state.globalEnabled,
  });
  state.needsReload = true;
  await refresh();
});

els.pauseTempBtn.addEventListener("click", async () => {
  if (!state.globalEnabled) {
    await api.runtime.sendMessage({ type: "TOGGLE_GLOBAL", enabled: true });
  } else {
    await api.runtime.sendMessage({ type: "PAUSE_TEMPORARY", seconds: 30 });
  }
  state.needsReload = true;
  await refresh();
});

els.reloadPageBtn.addEventListener("click", async () => {
  if (typeof state.tabId === "number") {
    await api.tabs.reload(state.tabId);
  }
  window.close();
});

els.pickerBtn.addEventListener("click", async () => {
  if (typeof state.tabId !== "number") return;
  await api.runtime.sendMessage({ type: "LAUNCH_PICKER", tabId: state.tabId });
  window.close();
});

els.logBtn.addEventListener("click", async () => {
  const qs = typeof state.tabId === "number" ? `?tabId=${state.tabId}` : "";
  await api.tabs.create({ url: api.runtime.getURL(`log/log.html${qs}`) });
  window.close();
});

const openOptions = async () => {
  await api.tabs.create({ url: api.runtime.getURL("options/options.html") });
  window.close();
};
els.openSettingsTopBtn.addEventListener("click", openOptions);
els.optionsBtn.addEventListener("click", openOptions);

refresh();
