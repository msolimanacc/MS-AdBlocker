(function () {
  "use strict";

  // 1. Theme toggle with localStorage persistence
  const themeBtn = document.getElementById("themeToggle");
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const root = document.documentElement;
      const current = root.getAttribute("data-theme") || "system";
      const prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
      const isDark = current === "dark" || (current === "system" && prefersDark);
      const next = isDark ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try {
        localStorage.setItem("msab-theme", next);
      } catch {}
    });
  }

  // 2. Browser tabs + synced install panels
  const tabs = Array.from(document.querySelectorAll("[data-browser-tab]"));
  const downloadPanels = Array.from(document.querySelectorAll("[data-browser-panel]"));
  const installPanels = Array.from(document.querySelectorAll("[data-install-panel]"));
  const heroPrimaryBtn = document.getElementById("heroPrimaryBtn");
  const heroBrowserName = document.getElementById("heroBrowserName");
  const heroPrimaryExt = document.getElementById("heroPrimaryExt");
  const heroFallbackBtn = document.getElementById("heroFallbackBtn");

  function selectBrowser(browserId, updateHero = false) {
    const activeTab = tabs.find((t) => t.dataset.browserTab === browserId);
    if (!activeTab) return;

    for (const tab of tabs) {
      const on = tab.dataset.browserTab === browserId;
      tab.classList.toggle("active", on);
      tab.setAttribute("aria-selected", on ? "true" : "false");
    }
    for (const panel of downloadPanels) {
      panel.classList.toggle("hidden", panel.dataset.browserPanel !== browserId);
    }
    for (const panel of installPanels) {
      panel.classList.toggle("hidden", panel.dataset.installPanel !== browserId);
    }

    if (updateHero && heroPrimaryBtn && activeTab.dataset.primaryUrl) {
      heroPrimaryBtn.href = activeTab.dataset.primaryUrl;
      if (heroBrowserName) heroBrowserName.textContent = activeTab.dataset.browserShort || browserId;
      if (heroPrimaryExt) heroPrimaryExt.textContent = activeTab.dataset.primaryExt || "zip";
      if (heroFallbackBtn) {
        if (activeTab.dataset.fallbackUrl) {
          heroFallbackBtn.href = activeTab.dataset.fallbackUrl;
          heroFallbackBtn.textContent = `Unpacked .${activeTab.dataset.fallbackExt || "zip"}`;
          heroFallbackBtn.classList.remove("hidden");
        } else {
          heroFallbackBtn.classList.add("hidden");
        }
      }
    }
  }

  tabs.forEach((tab, idx) => {
    tab.addEventListener("click", () => selectBrowser(tab.dataset.browserTab, false));
    tab.addEventListener("keydown", (e) => {
      if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
        e.preventDefault();
        const dir = e.key === "ArrowRight" ? 1 : -1;
        const nextTab = tabs[(idx + dir + tabs.length) % tabs.length];
        nextTab.focus();
        selectBrowser(nextTab.dataset.browserTab, false);
      }
    });
  });

  // Refine Brave detection client-side (Brave hides itself from User-Agent)
  if (navigator.brave && typeof navigator.brave.isBrave === "function") {
    navigator.brave
      .isBrave()
      .then((isBrave) => {
        if (isBrave) selectBrowser("brave", true);
      })
      .catch(() => {});
  }

  // 3. Copy-to-clipboard chips
  document.addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-copy]");
    if (!btn) return;
    const text = btn.getAttribute("data-copy") || "";
    const label = btn.querySelector(".copy-state");
    try {
      await navigator.clipboard.writeText(text);
      if (label) {
        const prev = label.textContent;
        label.textContent = "Copied";
        setTimeout(() => {
          label.textContent = prev;
        }, 1600);
      }
    } catch {
      if (label) label.textContent = "Select";
    }
  });

  // 4. Interactive Hero Popup Shield Preview
  const popupMock = document.getElementById("popupMock");
  const mockShieldBtn = document.getElementById("mockShieldBtn");
  const mockShieldGlyph = document.getElementById("mockShieldGlyph");
  const mockStatusText = document.getElementById("mockStatusText");
  const mockPageCount = document.getElementById("mockPageCount");

  if (popupMock && mockShieldBtn) {
    let active = true;
    let pageCount = 14;
    mockShieldBtn.addEventListener("click", () => {
      active = !active;
      popupMock.setAttribute("data-protected", String(active));
      mockShieldBtn.setAttribute("aria-pressed", String(active));
      if (mockShieldGlyph) {
        mockShieldGlyph.setAttribute(
          "d",
          active ? "M22 33l7 7 14-15" : "M24 22v20M40 22v20"
        );
      }
      if (mockStatusText) {
        mockStatusText.textContent = active
          ? "Protection is enabled"
          : "Protection is paused on this site";
      }
      if (mockPageCount) {
        if (active) pageCount += 1;
        mockPageCount.textContent = active ? String(pageCount) : "0";
      }
    });
  }

  // 5. Screenshot Lightbox
  const triggers = Array.from(document.querySelectorAll("[data-lightbox-index]"));
  const lightbox = document.getElementById("screenshotLightbox");
  const lightboxImg = document.getElementById("lightboxImg");
  const lightboxTitle = document.getElementById("lightboxTitle");
  const lightboxCaption = document.getElementById("lightboxCaption");
  const lightboxPrev = document.getElementById("lightboxPrev");
  const lightboxNext = document.getElementById("lightboxNext");
  const lightboxClose = document.getElementById("lightboxClose");

  if (lightbox && lightboxImg && triggers.length > 0 && typeof lightbox.showModal === "function") {
    let currentIndex = 0;

    function renderSlide(index) {
      currentIndex = (index + triggers.length) % triggers.length;
      const btn = triggers[currentIndex];
      const src = btn.getAttribute("data-lightbox-src") || "";
      const title = btn.getAttribute("data-lightbox-title") || "";
      const caption = btn.getAttribute("data-lightbox-caption") || "";
      lightboxImg.src = src;
      lightboxImg.alt = title;
      if (lightboxTitle) lightboxTitle.textContent = title;
      if (lightboxCaption) lightboxCaption.textContent = caption;
    }

    triggers.forEach((btn, idx) => {
      btn.addEventListener("click", () => {
        renderSlide(idx);
        lightbox.showModal();
      });
    });

    if (lightboxPrev) {
      lightboxPrev.addEventListener("click", () => renderSlide(currentIndex - 1));
    }
    if (lightboxNext) {
      lightboxNext.addEventListener("click", () => renderSlide(currentIndex + 1));
    }
    if (lightboxClose) {
      lightboxClose.addEventListener("click", () => lightbox.close());
    }

    // Fallback backdrop dismiss for browsers without closedby="any"
    lightbox.addEventListener("click", (e) => {
      if (e.target === lightbox) lightbox.close();
    });

    document.addEventListener("keydown", (e) => {
      if (!lightbox.open) return;
      if (e.key === "ArrowLeft") {
        e.preventDefault();
        renderSlide(currentIndex - 1);
      } else if (e.key === "ArrowRight") {
        e.preventDefault();
        renderSlide(currentIndex + 1);
      }
    });
  }
})();
