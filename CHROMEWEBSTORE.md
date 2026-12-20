# MS-AdBlocker — Store Listing & Publishing Guide

**Last Updated:** 2026-12-20  
**Version:** 1.0.0

## Listing Summary

**Name:** MS-AdBlocker  
**Short Description:** Blocks banner ads, popups, video ads, trackers, and cookie annoyances on every website with a visual element picker and live log.

**Full Description:**  
Browse faster and cleaner with MS-AdBlocker. It blocks display ads, video ads, popups, trackers, phishing sites, and cookie consent overlays across all websites—while letting you pause protection on any site in one click.

Key features:
- **All-around ad & tracker blocking:** Stops banners, popunders, sponsored widgets, video ads, and third-party tracking requests before they slow down pages.
- **Clean page layout:** Automatically removes leftover blank spaces where ads used to appear and hides cookie/newsletter popups.
- **Visual Element Picker:** Click any unwanted page element, adjust selection size with a slider, preview the result, and hide it permanently.
- **Privacy / Stealth Mode:** Removes tracking tags (like `utm_*` and `fbclid`) from URLs, blocks ping beacons, and sends privacy preference signals (`DNT` and `GPC`).
- **Live Filtering Log:** Inspect blocked and allowed items in real time and block or unblock domains in one click.
- **Allowlist & Custom Rules:** Pause protection on trusted sites, invert the allowlist, or manage custom filter rules with instant validation and JSON backup/restore.
- **100% Local & Private:** All filtering happens on your device. No accounts, no analytics, and no browsing data ever leaves your browser.

## Permissions Justification

| Permission | Plain-English Justification |
|---|---|
| `declarativeNetRequest` | Blocks known ad, tracker, and phishing requests natively in the browser without reading private page content. |
| `declarativeNetRequestWithHostAccess` | Applies user-configured URL tracking parameter removal, header privacy options, and per-site allowlist exceptions. |
| `storage` | Saves user settings, filter selections, allowlist entries, custom rules, and blocked-count statistics locally on the device. |
| `tabs` | Reads the active tab's website address to show per-site protection status, badge count, and the Filtering Log tab selector. |
| `scripting` | Injects the visual Element Picker when requested by the user and runs built-in anti-adblock/popup protections on protected websites. |
| `webRequest` | Observes request outcomes (read-only) to populate the live Filtering Log and blocked-request badge counter. |
| `contextMenus` | Adds right-click menu options to block an element or pause/resume protection on the current website. |
| `alarms` | Automatically resumes protection after the user chooses "Pause for 30 seconds". |
| `activeTab` | Supports launching the visual Element Picker on the current page when clicked from the popup or right-click menu. |
| `host_permissions: <all_urls>` | Required so ad blocking, cosmetic hiding, URL tracking cleanup, and the Element Picker work across every website the user visits. |

## Privacy & Data Use

- **Data collected:** None.
- **Data transmitted off-device:** None. All filtering rules, statistics, allowlists, and logs remain strictly local in browser storage.
- **Remote code execution:** None. All scripts are bundled inside the extension package.

## Pre-Publish Checklist

- [x] Manifest V3 only, zero inline scripts or event handlers
- [x] Real PNG icons at 16, 32, 48, and 128 px
- [x] `declarativeNetRequestFeedback` excluded from production builds
- [x] Static enabled DNR rules <= 28,000 (safe under Chrome's 30,000 guaranteed limit)
- [ ] Add 1–3 store screenshots (1280×800) before store submission
- [ ] Host a public privacy policy URL matching the disclosures above
- [ ] Exclude `.git/`, `filters/cache/`, and `CHROMEWEBSTORE.md` (already excluded by `scripts/build.py` ZIPs)

## Version History

- **1.0.0 (2026-12-20):** Initial cross-browser MV3 release (Chrome/Edge/Brave & Firefox) with compiled AdGuard filter rulesets, cosmetic hiding, safe scriptlets, Stealth Mode, Element Picker, Options Dashboard, and live Filtering Log.
