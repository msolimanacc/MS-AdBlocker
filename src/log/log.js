import { api, extractHostname } from "../shared/browser-api.js";

let allEntries = [];
let selectedEntry = null;
let statusFilter = "all";
let pausedStream = false;
let toastTimer = null;

const params = new URLSearchParams(location.search);
let selectedTabId = params.get("tabId") || "all";

const els = {
  tabFilter: document.getElementById("tabFilter"),
  typeFilter: document.getElementById("typeFilter"),
  searchInput: document.getElementById("searchInput"),
  pauseStreamBtn: document.getElementById("pauseStreamBtn"),
  clearLogBtn: document.getElementById("clearLogBtn"),
  entryCount: document.getElementById("entryCount"),
  logBody: document.getElementById("logBody"),
  emptyState: document.getElementById("emptyState"),
  detailDrawer: document.getElementById("detailDrawer"),
  closeDrawerBtn: document.getElementById("closeDrawerBtn"),
  drawerContent: document.getElementById("drawerContent"),
  drawerActions: document.getElementById("drawerActions"),
  toast: document.getElementById("toast"),
};

function showToast(text) {
  els.toast.textContent = text;
  els.toast.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => els.toast.classList.add("hidden"), 2500);
}

function statusPillClass(status) {
  if (status === "blocked") return "pill-red";
  if (status === "cosmetic") return "pill-amber";
  if (status === "scriptlet") return "pill-grey";
  return "pill-green";
}

function formatTime(ts) {
  return new Date(ts).toLocaleTimeString([], {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function renderTabs(tabs) {
  const prev = selectedTabId;
  els.tabFilter.textContent = "";
  const allOpt = document.createElement("option");
  allOpt.value = "all";
  allOpt.textContent = "All Tabs";
  els.tabFilter.appendChild(allOpt);

  for (const t of tabs || []) {
    const opt = document.createElement("option");
    opt.value = String(t.id);
    opt.textContent = t.hostname ? `${t.hostname} — ${t.title.slice(0, 32)}` : t.title.slice(0, 42);
    els.tabFilter.appendChild(opt);
  }
  if (Array.from(els.tabFilter.options).some((o) => o.value === prev)) {
    els.tabFilter.value = prev;
  } else {
    selectedTabId = "all";
    els.tabFilter.value = "all";
  }
}

function filteredEntries() {
  const q = els.searchInput.value.trim().toLowerCase();
  const rtype = els.typeFilter.value;
  return allEntries.filter((e) => {
    if (selectedTabId !== "all" && String(e.tabId) !== selectedTabId) return false;
    if (statusFilter !== "all" && e.status !== statusFilter) return false;
    if (rtype !== "all" && e.type !== rtype) return false;
    if (q) {
      const hay = `${e.hostname} ${e.url} ${e.rule} ${e.source}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

function renderDrawer(entry) {
  selectedEntry = entry;
  if (!entry) {
    els.detailDrawer.classList.add("hidden");
    return;
  }
  els.detailDrawer.classList.remove("hidden");
  els.drawerContent.textContent = "";
  els.drawerActions.textContent = "";

  const fields = [
    ["Status", entry.status],
    ["Type", entry.type],
    ["Site", entry.hostname || "—"],
    ["URL", entry.url || "—"],
    ["Source", entry.source || "—"],
    ["Rule / Detail", entry.rule || "—"],
  ];

  for (const [label, value] of fields) {
    const wrap = document.createElement("div");
    wrap.className = "detail-item";
    const lbl = document.createElement("label");
    lbl.textContent = label;
    const val = document.createElement("div");
    val.textContent = value;
    wrap.append(lbl, val);
    els.drawerContent.appendChild(wrap);
  }

  const reqHost = extractHostname(entry.url);
  if (entry.status === "allowed" && reqHost) {
    const blockDomBtn = document.createElement("button");
    blockDomBtn.className = "btn btn-danger";
    blockDomBtn.textContent = `Block domain: ||${reqHost}^`;
    blockDomBtn.addEventListener("click", async () => {
      const res = await api.runtime.sendMessage({
        type: "ADD_USER_RULE",
        rule: `||${reqHost}^`,
      });
      showToast(res?.ok ? `Blocked ${reqHost}` : "Failed to add rule");
    });
    els.drawerActions.appendChild(blockDomBtn);

    if (entry.url && entry.url.length < 180) {
      const blockUrlBtn = document.createElement("button");
      blockUrlBtn.className = "btn";
      blockUrlBtn.textContent = "Block exact URL";
      blockUrlBtn.addEventListener("click", async () => {
        const res = await api.runtime.sendMessage({
          type: "ADD_USER_RULE",
          rule: `|${entry.url}|`,
        });
        showToast(res?.ok ? "URL blocked in User Rules" : "Failed to add rule");
      });
      els.drawerActions.appendChild(blockUrlBtn);
    }
  } else if (entry.status === "blocked" && reqHost) {
    const unblockBtn = document.createElement("button");
    unblockBtn.className = "btn btn-primary";
    unblockBtn.textContent = `Unblock domain: @@||${reqHost}^`;
    unblockBtn.addEventListener("click", async () => {
      const res = await api.runtime.sendMessage({
        type: "ADD_USER_RULE",
        rule: `@@||${reqHost}^`,
      });
      showToast(res?.ok ? `Unblocked ${reqHost}` : "Failed to add rule");
    });
    els.drawerActions.appendChild(unblockBtn);
  }

  if (entry.hostname) {
    const allowBtn = document.createElement("button");
    allowBtn.className = "btn";
    allowBtn.textContent = `Toggle allowlist for ${entry.hostname}`;
    allowBtn.addEventListener("click", async () => {
      const res = await api.runtime.sendMessage({
        type: "TOGGLE_SITE_ALLOWLIST",
        hostname: entry.hostname,
      });
      showToast(
        res?.ok
          ? res.listed
            ? `Added ${entry.hostname} to allowlist`
            : `Removed ${entry.hostname} from allowlist`
          : "Action failed"
      );
    });
    els.drawerActions.appendChild(allowBtn);
  }
}

function renderTable() {
  const rows = filteredEntries();
  els.entryCount.textContent = `${rows.length} ${rows.length === 1 ? "entry" : "entries"}`;
  els.logBody.textContent = "";
  els.emptyState.classList.toggle("hidden", rows.length > 0);

  const frag = document.createDocumentFragment();
  for (const entry of rows) {
    const tr = document.createElement("tr");
    if (selectedEntry?.id === entry.id) tr.classList.add("selected");

    const tdTime = document.createElement("td");
    tdTime.className = "mono";
    tdTime.textContent = formatTime(entry.ts);

    const tdStatus = document.createElement("td");
    const pill = document.createElement("span");
    pill.className = `badge-pill ${statusPillClass(entry.status)}`;
    pill.textContent = entry.status;
    tdStatus.appendChild(pill);

    const tdType = document.createElement("td");
    tdType.className = "mono";
    tdType.textContent = entry.type;

    const tdSite = document.createElement("td");
    tdSite.textContent = entry.hostname || "—";

    const tdTarget = document.createElement("td");
    tdTarget.className = "mono";
    tdTarget.textContent = entry.status === "cosmetic" || entry.status === "scriptlet"
      ? entry.rule || entry.url
      : entry.url || entry.rule;
    tdTarget.title = entry.url || entry.rule || "";

    tr.append(tdTime, tdStatus, tdType, tdSite, tdTarget);
    tr.addEventListener("click", () => {
      renderDrawer(entry);
      renderTable();
    });
    frag.appendChild(tr);
  }
  els.logBody.appendChild(frag);
}

async function refresh() {
  const res = await api.runtime.sendMessage({ type: "GET_LOG" });
  if (!res?.ok) return;
  allEntries = res.entries || [];
  renderTabs(res.tabs || []);
  renderTable();
}

// Filters
els.tabFilter.addEventListener("change", () => {
  selectedTabId = els.tabFilter.value;
  renderTable();
});
els.typeFilter.addEventListener("change", renderTable);
els.searchInput.addEventListener("input", renderTable);

document.querySelectorAll(".chip").forEach((chip) => {
  chip.addEventListener("click", () => {
    document.querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
    chip.classList.add("active");
    statusFilter = chip.dataset.status;
    renderTable();
  });
});

els.pauseStreamBtn.addEventListener("click", () => {
  pausedStream = !pausedStream;
  els.pauseStreamBtn.textContent = pausedStream ? "Resume" : "Pause";
});

els.clearLogBtn.addEventListener("click", async () => {
  await api.runtime.sendMessage({ type: "CLEAR_LOG" });
  allEntries = [];
  renderDrawer(null);
  renderTable();
  showToast("Filtering log cleared");
});

els.closeDrawerBtn.addEventListener("click", () => {
  renderDrawer(null);
  renderTable();
});

// Live updates from session storage
api.storage.onChanged.addListener((changes, areaName) => {
  if (pausedStream) return;
  if ((areaName === "session" || areaName === "local") && changes.filteringLog) {
    allEntries = changes.filteringLog.newValue || [];
    renderTable();
  }
});

// Apply user theme
async function init() {
  const { settings } = await api.storage.local.get("settings");
  document.documentElement.setAttribute("data-theme", settings?.ui?.theme || "system");
  await refresh();
}

init();
