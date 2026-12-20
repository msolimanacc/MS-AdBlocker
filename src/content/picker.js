/**
 * MS-AdBlocker Visual Element Picker (AdGuard-style Assistant).
 * Injected on demand inside an isolated Shadow DOM host.
 */

(() => {
  const api = globalThis.browser ?? globalThis.chrome;
  const HOST_ID = "ms-adblocker-picker-host";

  // Toggle off if already open.
  const existing = document.getElementById(HOST_ID);
  if (existing) {
    existing.remove();
    globalThis.__msAdBlockerPickerActive = false;
    return;
  }
  globalThis.__msAdBlockerPickerActive = true;

  const HOSTNAME = (location.hostname || "").toLowerCase().replace(/\.+$/, "");
  let locked = false;
  let hoveredEl = null;
  let chain = [];
  let chainIndex = 0;
  let previewActive = false;
  let previewStyleEl = null;

  const host = document.createElement("div");
  host.id = HOST_ID;
  host.style.cssText =
    "position:fixed!important;inset:0!important;z-index:2147483647!important;pointer-events:none!important;";
  const shadow = host.attachShadow({ mode: "open" });

  const css = document.createElement("style");
  css.textContent = `
    * { box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; }
    .highlight {
      position: fixed;
      border: 2px solid #67b279;
      background: rgba(103, 178, 121, 0.22);
      border-radius: 3px;
      pointer-events: none;
      transition: all 60ms ease;
      display: none;
    }
    .tag-pill {
      position: fixed;
      background: #1e2125;
      color: #fff;
      font-size: 11px;
      font-family: ui-monospace, monospace;
      padding: 2px 7px;
      border-radius: 4px;
      border: 1px solid #67b279;
      pointer-events: none;
      display: none;
      max-width: 320px;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .hint-bar {
      position: fixed;
      top: 14px;
      left: 50%;
      transform: translateX(-50%);
      background: #1e2125;
      color: #fff;
      border: 1px solid #67b279;
      border-radius: 999px;
      padding: 7px 16px;
      font-size: 12px;
      display: flex;
      align-items: center;
      gap: 10px;
      box-shadow: 0 6px 20px rgba(0,0,0,0.35);
      pointer-events: auto;
    }
    .panel {
      position: fixed;
      bottom: 20px;
      right: 20px;
      width: 330px;
      background: #1e2125;
      color: #edf2ee;
      border: 1px solid #3c434a;
      border-radius: 12px;
      padding: 14px;
      box-shadow: 0 12px 32px rgba(0,0,0,0.45);
      pointer-events: auto;
      display: none;
    }
    .panel.open { display: block; }
    .panel-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 10px;
      font-weight: 600;
      font-size: 14px;
    }
    .panel-header span { color: #67b279; }
    .field-label {
      display: flex;
      justify-content: space-between;
      font-size: 11px;
      color: #98a29c;
      margin-bottom: 4px;
    }
    input[type="range"] {
      width: 100%;
      accent-color: #67b279;
      margin-bottom: 10px;
    }
    input[type="text"] {
      width: 100%;
      background: #141618;
      color: #edf2ee;
      border: 1px solid #3c434a;
      border-radius: 6px;
      padding: 7px 9px;
      font-size: 12px;
      font-family: ui-monospace, monospace;
      margin-bottom: 10px;
    }
    .actions {
      display: flex;
      gap: 8px;
      justify-content: flex-end;
    }
    button {
      border: 1px solid #3c434a;
      background: #2a2e33;
      color: #edf2ee;
      border-radius: 7px;
      padding: 6px 12px;
      font-size: 12px;
      font-weight: 500;
      cursor: pointer;
    }
    button:hover { background: #363c42; }
    button.primary {
      background: #67b279;
      border-color: #67b279;
      color: #fff;
    }
    button.primary:hover { background: #529e65; }
    button.active {
      background: rgba(103, 178, 121, 0.2);
      border-color: #67b279;
      color: #8ee0a0;
    }
  `;
  shadow.appendChild(css);

  const highlight = document.createElement("div");
  highlight.className = "highlight";
  const tagPill = document.createElement("div");
  tagPill.className = "tag-pill";

  const hintBar = document.createElement("div");
  hintBar.className = "hint-bar";
  const hintText = document.createElement("span");
  hintText.textContent = "MS-AdBlocker Picker: Click an ad element to block (Esc to cancel)";
  const hintCancel = document.createElement("button");
  hintCancel.textContent = "Cancel";
  hintBar.append(hintText, hintCancel);

  const panel = document.createElement("div");
  panel.className = "panel";

  const header = document.createElement("div");
  header.className = "panel-header";
  const titleEl = document.createElement("span");
  titleEl.textContent = "Block Element";
  const hostEl = document.createElement("small");
  hostEl.style.color = "#98a29c";
  hostEl.textContent = HOSTNAME;
  header.append(titleEl, hostEl);

  const sliderLabel = document.createElement("div");
  sliderLabel.className = "field-label";
  const slLeft = document.createElement("span");
  slLeft.textContent = "Selection area (child / parent)";
  const slRight = document.createElement("span");
  slRight.id = "ms-level";
  slRight.textContent = "1 / 1";
  sliderLabel.append(slLeft, slRight);

  const slider = document.createElement("input");
  slider.type = "range";
  slider.min = "0";
  slider.max = "0";
  slider.value = "0";

  const selLabel = document.createElement("div");
  selLabel.className = "field-label";
  const selLeft = document.createElement("span");
  selLeft.textContent = "CSS selector";
  const matchCountEl = document.createElement("span");
  matchCountEl.textContent = "0 matches";
  selLabel.append(selLeft, matchCountEl);

  const selInput = document.createElement("input");
  selInput.type = "text";
  selInput.spellcheck = false;

  const actions = document.createElement("div");
  actions.className = "actions";
  const cancelBtn = document.createElement("button");
  cancelBtn.textContent = "Cancel";
  const previewBtn = document.createElement("button");
  previewBtn.textContent = "Preview";
  const blockBtn = document.createElement("button");
  blockBtn.className = "primary";
  blockBtn.textContent = "Block";
  actions.append(cancelBtn, previewBtn, blockBtn);

  panel.append(header, sliderLabel, slider, selLabel, selInput, actions);
  shadow.append(highlight, tagPill, hintBar, panel);
  document.documentElement.appendChild(host);

  function isStableId(id) {
    if (!id || id.length > 48) return false;
    if (/^\d/.test(id)) return false;
    if (/[0-9]{5,}/.test(id)) return false;
    return /^[A-Za-z_-][A-Za-z0-9_-]*$/.test(id);
  }

  function generateSelector(el) {
    if (!el || el.nodeType !== 1) return "";
    if (isStableId(el.id)) {
      return `#${CSS.escape(el.id)}`;
    }
    const parts = [];
    let cur = el;
    let depth = 0;
    while (cur && cur.nodeType === 1 && cur !== document.body && cur !== document.documentElement && depth < 4) {
      let part = cur.tagName.toLowerCase();
      if (isStableId(cur.id)) {
        parts.unshift(`#${CSS.escape(cur.id)}`);
        break;
      }
      const stableClasses = Array.from(cur.classList || [])
        .filter((c) => c && c.length < 36 && !/[0-9]{4,}/.test(c) && !c.startsWith("ms-adblocker"))
        .slice(0, 2);
      if (stableClasses.length > 0) {
        part += stableClasses.map((c) => `.${CSS.escape(c)}`).join("");
      } else if (cur.parentElement) {
        const siblings = Array.from(cur.parentElement.children).filter(
          (s) => s.tagName === cur.tagName
        );
        if (siblings.length > 1) {
          part += `:nth-of-type(${siblings.indexOf(cur) + 1})`;
        }
      }
      parts.unshift(part);
      depth += 1;
      const joined = parts.join(" > ");
      try {
        if (document.querySelectorAll(joined).length === 1) break;
      } catch {
        break;
      }
      cur = cur.parentElement;
    }
    return parts.join(" > ");
  }

  function drawHighlight(el) {
    if (!el || el.nodeType !== 1) {
      highlight.style.display = "none";
      tagPill.style.display = "none";
      return;
    }
    const r = el.getBoundingClientRect();
    highlight.style.display = "block";
    highlight.style.left = `${Math.max(0, r.left)}px`;
    highlight.style.top = `${Math.max(0, r.top)}px`;
    highlight.style.width = `${Math.max(0, r.width)}px`;
    highlight.style.height = `${Math.max(0, r.height)}px`;

    const sel = generateSelector(el);
    tagPill.textContent = `${el.tagName.toLowerCase()}  ${sel}`;
    tagPill.style.display = "block";
    tagPill.style.left = `${Math.max(4, Math.min(window.innerWidth - 320, r.left))}px`;
    tagPill.style.top = `${r.top > 28 ? r.top - 24 : r.bottom + 4}px`;
  }

  function updateMatchCount() {
    const sel = selInput.value.trim();
    if (!sel) {
      matchCountEl.textContent = "0 matches";
      return 0;
    }
    try {
      const count = document.querySelectorAll(sel).length;
      matchCountEl.textContent = `${count} match${count === 1 ? "" : "es"}`;
      return count;
    } catch {
      matchCountEl.textContent = "invalid selector";
      return 0;
    }
  }

  function clearPreview() {
    if (previewStyleEl) {
      previewStyleEl.remove();
      previewStyleEl = null;
    }
    previewActive = false;
    previewBtn.classList.remove("active");
    previewBtn.textContent = "Preview";
  }

  function applyPreview() {
    clearPreview();
    const sel = selInput.value.trim();
    if (!sel) return;
    try {
      document.querySelectorAll(sel);
    } catch {
      return;
    }
    previewStyleEl = document.createElement("style");
    previewStyleEl.textContent = `${sel} { display: none !important; }`;
    (document.head || document.documentElement).appendChild(previewStyleEl);
    previewActive = true;
    previewBtn.classList.add("active");
    previewBtn.textContent = "Unpreview";
    highlight.style.display = "none";
    tagPill.style.display = "none";
  }

  function buildAncestorChain(el) {
    const list = [];
    let cur = el;
    while (cur && cur.nodeType === 1 && cur !== document.body && cur !== document.documentElement) {
      list.push(cur);
      cur = cur.parentElement;
    }
    return list;
  }

  function cleanup() {
    clearPreview();
    document.removeEventListener("mousemove", onMove, true);
    document.removeEventListener("click", onClick, true);
    document.removeEventListener("keydown", onKeyDown, true);
    host.remove();
    globalThis.__msAdBlockerPickerActive = false;
  }

  function elementUnderPointer(x, y) {
    const stack = document.elementsFromPoint(x, y);
    for (const el of stack) {
      if (el === host || host.contains(el)) continue;
      if (el === document.documentElement || el === document.body) continue;
      return el;
    }
    return null;
  }

  function onMove(ev) {
    if (locked) return;
    const target = elementUnderPointer(ev.clientX, ev.clientY);
    if (target && target !== hoveredEl) {
      hoveredEl = target;
      drawHighlight(target);
    }
  }

  function onClick(ev) {
    const path = ev.composedPath ? ev.composedPath() : [];
    if (path.includes(host)) return;
    if (locked) return;

    ev.preventDefault();
    ev.stopPropagation();
    ev.stopImmediatePropagation();

    const target = elementUnderPointer(ev.clientX, ev.clientY) || hoveredEl;
    if (!target) return;

    locked = true;
    chain = buildAncestorChain(target);
    chainIndex = 0;
    slider.min = "0";
    slider.max = String(Math.max(0, chain.length - 1));
    slider.value = "0";
    slRight.textContent = `1 / ${chain.length}`;

    selInput.value = generateSelector(target);
    updateMatchCount();
    hintBar.style.display = "none";
    panel.classList.add("open");
    drawHighlight(target);
  }

  function onKeyDown(ev) {
    if (ev.key === "Escape") {
      ev.preventDefault();
      cleanup();
    }
  }

  slider.addEventListener("input", () => {
    const idx = Number(slider.value) || 0;
    if (idx < 0 || idx >= chain.length) return;
    chainIndex = idx;
    slRight.textContent = `${idx + 1} / ${chain.length}`;
    const el = chain[idx];
    selInput.value = generateSelector(el);
    updateMatchCount();
    if (previewActive) applyPreview();
    else drawHighlight(el);
  });

  selInput.addEventListener("input", () => {
    updateMatchCount();
    if (previewActive) applyPreview();
  });

  previewBtn.addEventListener("click", () => {
    if (previewActive) {
      clearPreview();
      if (chain[chainIndex]) drawHighlight(chain[chainIndex]);
    } else {
      applyPreview();
    }
  });

  hintCancel.addEventListener("click", cleanup);
  cancelBtn.addEventListener("click", cleanup);

  blockBtn.addEventListener("click", async () => {
    const sel = selInput.value.trim();
    if (!sel) return;
    const rule = `${HOSTNAME}##${sel}`;
    clearPreview();
    cleanup();
    try {
      await api.runtime.sendMessage({
        type: "ADD_USER_RULE",
        rule,
      });
    } catch {
      // Non-fatal
    }
  });

  document.addEventListener("mousemove", onMove, true);
  document.addEventListener("click", onClick, true);
  document.addEventListener("keydown", onKeyDown, true);
})();
