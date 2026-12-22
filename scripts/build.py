#!/usr/bin/env python3
"""Cross-browser MV3 packager & validator for MS-AdBlocker (Chrome & Firefox)."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import compile_filters  # noqa: E402
import generate_icons  # noqa: E402
import pack_crx  # noqa: E402

INLINE_EVENT_RE = re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE)
INLINE_SCRIPT_RE = re.compile(r"<script\b(?![^>]*\bsrc=)[^>]*>.*?</script>", re.IGNORECASE | re.DOTALL)
MV2_FORBIDDEN_KEYS = {"browser_action", "page_action", "content_security_policy_v2"}


def build_manifest(base: dict[str, Any], target: str, dev: bool = False) -> dict[str, Any]:
    """Derive target-specific MV3 manifest (chrome or firefox)."""
    m = json.loads(json.dumps(base))
    perms = list(m.get("permissions", []))
    if dev and "declarativeNetRequestFeedback" not in perms:
        perms.append("declarativeNetRequestFeedback")
    elif not dev and "declarativeNetRequestFeedback" in perms:
        perms.remove("declarativeNetRequestFeedback")
    m["permissions"] = perms

    if target == "chrome":
        m["background"] = {
            "service_worker": "background/service-worker.js",
            "type": "module",
        }
        m["minimum_chrome_version"] = "114"
    elif target == "firefox":
        m["background"] = {
            "scripts": ["background/service-worker.js"],
            "type": "module",
        }
        m.setdefault("action", {})["default_area"] = "navbar"
        m["browser_specific_settings"] = {
            "gecko": {
                "id": "ms-adblocker@local",
                "strict_min_version": "140.0",
                "data_collection_permissions": {
                    "required": ["none"],
                },
            },
            "gecko_android": {
                "strict_min_version": "142.0",
            },
        }
    else:
        raise ValueError(f"Unsupported target: {target}")
    return m


def validate_dist(dist_dir: Path, target: str) -> list[str]:
    """Validate manifest, icons, DNR rulesets, and HTML CSP compliance."""
    errors: list[str] = []
    manifest_path = dist_dir / "manifest.json"
    if not manifest_path.exists():
        return [f"{target}: missing manifest.json"]

    m = json.loads(manifest_path.read_text(encoding="utf-8"))
    if m.get("manifest_version") != 3:
        errors.append(f"{target}: manifest_version must be 3")

    desc = m.get("description")
    if not isinstance(desc, str) or not desc.strip():
        errors.append(f"{target}: manifest description missing or empty")
    elif len(desc) > 132:
        errors.append(f"{target}: manifest description length {len(desc)} exceeds 132-character store limit")

    for bad in MV2_FORBIDDEN_KEYS:
        if bad in m:
            errors.append(f"{target}: forbidden MV2 key {bad}")

    bg = m.get("background", {})
    if target == "chrome" and "service_worker" not in bg:
        errors.append("chrome: background.service_worker missing")
    if target == "firefox":
        if "scripts" not in bg:
            errors.append("firefox: background.scripts missing")
        if m.get("action", {}).get("default_area") != "navbar":
            errors.append("firefox: action.default_area must be 'navbar' so icon is visible on toolbar")
        gecko = m.get("browser_specific_settings", {}).get("gecko", {})
        gecko_id = gecko.get("id")
        if not gecko_id:
            errors.append("firefox: browser_specific_settings.gecko.id missing")
        dcp = gecko.get("data_collection_permissions")
        req = dcp.get("required") if isinstance(dcp, dict) else None
        if not isinstance(req, list) or not req or not all(isinstance(item, str) and item for item in req):
            errors.append("firefox: browser_specific_settings.gecko.data_collection_permissions.required missing or empty")
        if not m.get("browser_specific_settings", {}).get("gecko_android", {}).get("strict_min_version"):
            errors.append("firefox: browser_specific_settings.gecko_android.strict_min_version missing")

    # Verify icons exist with exact pixel dimensions
    for key in ("icons",):
        for size_str, rel_path in m.get(key, {}).items():
            icon_file = dist_dir / rel_path
            if not icon_file.exists():
                errors.append(f"{target}: missing icon {rel_path}")
                continue
            with Image.open(icon_file) as im:
                expected = int(size_str)
                if im.size != (expected, expected):
                    errors.append(f"{target}: icon {rel_path} is {im.size}, expected {(expected, expected)}")

    for size_str, rel_path in m.get("action", {}).get("default_icon", {}).items():
        icon_file = dist_dir / rel_path
        if not icon_file.exists():
            errors.append(f"{target}: missing action default_icon {rel_path}")
            continue
        with Image.open(icon_file) as im:
            expected = int(size_str)
            if im.size != (expected, expected):
                errors.append(f"{target}: action default_icon {rel_path} is {im.size}, expected {(expected, expected)}")

    # Verify background stats-log.js uses extension-root-relative "/icons/" paths
    stats_log_path = dist_dir / "background" / "stats-log.js"
    if stats_log_path.exists():
        stats_js = stats_log_path.read_text(encoding="utf-8")
        if re.search(r'"icons/', stats_js):
            errors.append(f"{target}: background/stats-log.js must use leading-slash '/icons/' paths for Firefox")

    # Verify referenced UI/script files exist
    for rel in (
        m.get("action", {}).get("default_popup"),
        m.get("options_ui", {}).get("page"),
    ):
        if rel and not (dist_dir / rel).exists():
            errors.append(f"{target}: missing referenced page {rel}")

    for cs in m.get("content_scripts", []):
        for js in cs.get("js", []):
            if not (dist_dir / js).exists():
                errors.append(f"{target}: missing content script {js}")

    # Validate static DNR rulesets
    total_enabled = 0
    for rs in m.get("declarative_net_request", {}).get("rule_resources", []):
        rs_path = dist_dir / rs["path"]
        if not rs_path.exists():
            errors.append(f"{target}: missing ruleset {rs['path']}")
            continue
        rules = json.loads(rs_path.read_text(encoding="utf-8"))
        seen_ids: set[int] = set()
        for r in rules:
            r_errs = compile_filters.validate_dnr_rule(r)
            if r_errs:
                errors.append(f"{target}: {rs['id']} rule {r.get('id')} invalid: {r_errs}")
                break
            rid = r["id"]
            if rid in seen_ids:
                errors.append(f"{target}: {rs['id']} duplicate rule id {rid}")
                break
            seen_ids.add(rid)
        if rs.get("enabled"):
            total_enabled += len(rules)

    if total_enabled > 28000:
        errors.append(f"{target}: enabled static DNR rules {total_enabled} exceeds 28000 budget")

    # Verify HTML files have zero inline scripts & zero inline event handlers
    for html_file in dist_dir.rglob("*.html"):
        content = html_file.read_text(encoding="utf-8")
        if INLINE_SCRIPT_RE.search(content):
            errors.append(f"{target}: inline <script> found in {html_file.relative_to(dist_dir)}")
        if INLINE_EVENT_RE.search(content):
            errors.append(f"{target}: inline on* handler found in {html_file.relative_to(dist_dir)}")

    return errors


def zip_directory(src_dir: Path, zip_path: Path) -> None:
    """Create a reproducible ZIP archive with manifest.json at archive root."""
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for path in sorted(src_dir.rglob("*")):
            if path.is_file():
                zf.write(path, arcname=path.relative_to(src_dir).as_posix())


def copy_extension_tree(src_dir: Path, dst_dir: Path) -> None:
    """Copy extension files excluding manifest.base.json."""
    if dst_dir.exists():
        shutil.rmtree(dst_dir)
    dst_dir.mkdir(parents=True, exist_ok=True)
    for item in src_dir.iterdir():
        if item.name == "manifest.base.json":
            continue
        target = dst_dir / item.name
        if item.is_dir():
            shutil.copytree(item, target)
        else:
            shutil.copy2(item, target)


def _artifact_entry(fmt: str, file_path: Path, rel_path: str, mime_type: str) -> dict[str, Any]:
    return {
        "format": fmt,
        "fileName": file_path.name,
        "relativePath": rel_path,
        "mimeType": mime_type,
        "sizeBytes": file_path.stat().st_size,
        "sha256": pack_crx.sha256_file(file_path),
    }


def _build_catalog(
    base_manifest: dict[str, Any],
    metadata: dict[str, Any],
    extension_id: str,
    gecko_id: str,
    chrome_crx: Path,
    chrome_zip: Path,
    firefox_xpi: Path,
    firefox_zip: Path,
    updates_xml: Path,
    web_dl_dir: Path | None = None,
) -> dict[str, Any]:
    built_at = datetime.now(timezone.utc).isoformat()
    browsers: list[dict[str, Any]] = []

    def _resolve(browser_id: str, src: Path, dst_name: str, fmt: str, mime: str) -> dict[str, Any]:
        if web_dl_dir is not None:
            target = web_dl_dir / browser_id / dst_name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, target)
            return _artifact_entry(fmt, target, f"dl/{browser_id}/{dst_name}", mime)
        return _artifact_entry(fmt, src, src.name, mime)

    if web_dl_dir is not None:
        if web_dl_dir.exists():
            shutil.rmtree(web_dl_dir)
        web_dl_dir.mkdir(parents=True, exist_ok=True)

    for chromium_id, name, min_ver in (
        ("chrome", "Google Chrome", "114+"),
        ("edge", "Microsoft Edge", "114+"),
        ("brave", "Brave", "1.52+"),
        ("opera", "Opera", "100+"),
    ):
        primary = _resolve(
            chromium_id,
            chrome_crx,
            f"ms-adblocker-{chromium_id}.crx",
            "crx",
            "application/x-chrome-extension",
        )
        fallback = _resolve(
            chromium_id,
            chrome_zip,
            f"ms-adblocker-{chromium_id}.zip",
            "zip",
            "application/zip",
        )
        browsers.append(
            {
                "id": chromium_id,
                "name": name,
                "engine": "Chromium",
                "minVersion": min_ver,
                "primary": primary,
                "fallback": fallback,
            }
        )

    if web_dl_dir is not None:
        chrome_updates_dst = web_dl_dir / "chrome" / "updates.xml"
        chrome_updates_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(updates_xml, chrome_updates_dst)

    browsers.append(
        {
            "id": "firefox",
            "name": "Mozilla Firefox",
            "engine": "Gecko",
            "minVersion": "140+",
            "primary": _resolve(
                "firefox",
                firefox_xpi,
                "ms-adblocker-firefox.xpi",
                "xpi",
                "application/x-xpinstall",
            ),
            "fallback": _resolve(
                "firefox",
                firefox_zip,
                "ms-adblocker-firefox.zip",
                "zip",
                "application/zip",
            ),
        }
    )

    browsers.append(
        {
            "id": "safari",
            "name": "Apple Safari",
            "engine": "WebKit",
            "minVersion": "16.4+",
            "primary": _resolve(
                "safari",
                chrome_zip,
                "ms-adblocker-safari-webext.zip",
                "zip",
                "application/zip",
            ),
            "fallback": None,
        }
    )

    catalog = {
        "name": base_manifest.get("name", "MS-AdBlocker"),
        "version": base_manifest.get("version", "1.0.0"),
        "description": base_manifest.get("description", ""),
        "extensionId": extension_id,
        "geckoId": gecko_id,
        "builtAtUtc": built_at,
        "totalEnabledStaticRules": metadata.get("totalEnabledStaticRules", 0),
        "rulesets": [
            {
                "id": rs["id"],
                "name": rs["name"],
                "group": rs["group"],
                "description": rs["description"],
                "defaultEnabled": rs["defaultEnabled"],
                "version": rs["version"],
                "networkRuleCount": rs["networkRuleCount"],
                "cosmeticGenericCount": rs["cosmeticGenericCount"],
                "cosmeticDomainCount": rs["cosmeticDomainCount"],
                "scriptletsKept": rs["scriptletsKept"],
            }
            for rs in metadata.get("rulesets", [])
        ],
        "browsers": browsers,
    }
    return catalog


def build_all(
    offline: bool = False,
    dev: bool = False,
    budget_scale: float = 1.0,
    skip_compile: bool = False,
    key_path: Path | None = None,
    export_web: Path | None = None,
    export_images: Path | None = None,
    base_url: str = "http://localhost:8080",
) -> dict[str, Any]:
    src_dir = ROOT / "src"
    dist_root = ROOT / "dist"
    dist_root.mkdir(parents=True, exist_ok=True)
    resolved_key = Path(key_path) if key_path is not None else ROOT / "keys" / "ms-adblocker.pem"

    # 1. Generate icons if missing or always refresh
    generate_icons.generate_all_icons(src_dir / "icons")

    # 2. Compile filters
    metadata = None
    if not skip_compile or not (src_dir / "rules" / "metadata.json").exists():
        metadata = compile_filters.compile_all(
            out_dir=src_dir / "rules",
            cache_dir=ROOT / "filters" / "cache",
            seed_path=ROOT / "filters" / "fallback-seed.txt",
            builtin_scriptlets_path=ROOT / "filters" / "builtin-scriptlets.json",
            offline=offline,
            budget_scale=budget_scale,
        )
    else:
        metadata = json.loads((src_dir / "rules" / "metadata.json").read_text(encoding="utf-8"))

    # 3. Build Chrome & Firefox packages
    base_manifest = json.loads((src_dir / "manifest.base.json").read_text(encoding="utf-8"))
    results: dict[str, Any] = {"metadata": metadata, "targets": {}}

    for target in ("chrome", "firefox"):
        target_dir = dist_root / target
        copy_extension_tree(src_dir, target_dir)
        manifest = build_manifest(base_manifest, target, dev=dev)
        (target_dir / "manifest.json").write_text(
            json.dumps(manifest, indent=2), encoding="utf-8"
        )
        errors = validate_dist(target_dir, target)
        if errors:
            raise RuntimeError(f"Validation failed for {target}:\n" + "\n".join(errors))

        zip_path = dist_root / f"ms-adblocker-{target}.zip"
        zip_directory(target_dir, zip_path)
        results["targets"][target] = {
            "dir": str(target_dir),
            "zip": str(zip_path),
            "zipBytes": zip_path.stat().st_size,
        }

    # 4. Pack signed CRX3, XPI, updates.xml, and catalog.json
    chrome_zip = dist_root / "ms-adblocker-chrome.zip"
    firefox_zip = dist_root / "ms-adblocker-firefox.zip"
    chrome_crx = dist_root / "ms-adblocker-chrome.crx"
    firefox_xpi = dist_root / "ms-adblocker-firefox.xpi"

    crx_info = pack_crx.pack_crx3(chrome_zip, chrome_crx, resolved_key)
    crx_verify = pack_crx.verify_crx3(chrome_crx)
    if not crx_verify.get("valid"):
        raise RuntimeError("CRX3 verification failed")

    xpi_info = pack_crx.pack_xpi(firefox_zip, firefox_xpi)

    normalized_base = base_url.rstrip("/")
    updates_xml_path = dist_root / "updates.xml"
    updates_xml_path.write_text(
        pack_crx.generate_updates_xml(
            extension_id=crx_info["extensionId"],
            version=base_manifest.get("version", "1.0.0"),
            codebase_url=f"{normalized_base}/dl/chrome/ms-adblocker-chrome.crx",
        ),
        encoding="utf-8",
    )

    dist_catalog = _build_catalog(
        base_manifest=base_manifest,
        metadata=metadata,
        extension_id=crx_info["extensionId"],
        gecko_id=xpi_info["geckoId"],
        chrome_crx=chrome_crx,
        chrome_zip=chrome_zip,
        firefox_xpi=firefox_xpi,
        firefox_zip=firefox_zip,
        updates_xml=updates_xml_path,
        web_dl_dir=None,
    )
    (dist_root / "catalog.json").write_text(
        json.dumps(dist_catalog, indent=2), encoding="utf-8"
    )

    results["targets"]["chrome"]["crx"] = str(chrome_crx)
    results["targets"]["chrome"]["crxBytes"] = crx_info["sizeBytes"]
    results["targets"]["chrome"]["extensionId"] = crx_info["extensionId"]
    results["targets"]["firefox"]["xpi"] = str(firefox_xpi)
    results["targets"]["firefox"]["xpiBytes"] = xpi_info["sizeBytes"]
    results["targets"]["firefox"]["geckoId"] = xpi_info["geckoId"]
    results["updatesXml"] = str(updates_xml_path)
    results["catalog"] = dist_catalog

    # 5. Export packages to MVC wwwroot/dl if requested
    if export_web is not None:
        web_dl_dir = Path(export_web)
        web_catalog = _build_catalog(
            base_manifest=base_manifest,
            metadata=metadata,
            extension_id=crx_info["extensionId"],
            gecko_id=xpi_info["geckoId"],
            chrome_crx=chrome_crx,
            chrome_zip=chrome_zip,
            firefox_xpi=firefox_xpi,
            firefox_zip=firefox_zip,
            updates_xml=updates_xml_path,
            web_dl_dir=web_dl_dir,
        )
        (web_dl_dir / "catalog.json").write_text(
            json.dumps(web_catalog, indent=2), encoding="utf-8"
        )
        results["webExportDir"] = str(web_dl_dir)
        results["catalog"] = web_catalog

    if export_images is not None:
        img_dir = Path(export_images)
        img_dir.mkdir(parents=True, exist_ok=True)
        for icon_name in ("icon-32.png", "icon-128.png"):
            shutil.copy2(src_dir / "icons" / icon_name, img_dir / icon_name)

    return results


def main() -> None:
    parser = argparse.ArgumentParser(description="Build MS-AdBlocker for Chrome, Edge, Brave, Opera, Firefox, and Safari.")
    parser.add_argument("--offline", action="store_true", help="Compile filters offline.")
    parser.add_argument("--dev", action="store_true", help="Include declarativeNetRequestFeedback.")
    parser.add_argument("--budget", type=float, default=1.0, help="Scale factor for static budgets.")
    parser.add_argument("--skip-compile", action="store_true", help="Reuse existing src/rules.")
    parser.add_argument("--key-path", type=Path, default=None, help="Path to RSA-2048 PEM key for CRX3 signing.")
    parser.add_argument("--export-web", type=Path, default=None, help="Export browser packages to target dl directory.")
    parser.add_argument("--export-images", type=Path, default=None, help="Copy extension icons to target images directory.")
    parser.add_argument(
        "--sync-web",
        action="store_true",
        help="Export packages and icons to web/MSAdBlocker.Web/wwwroot/.",
    )
    parser.add_argument(
        "--base-url",
        default="http://localhost:8080",
        help="Base URL written into dist/updates.xml.",
    )
    args = parser.parse_args()

    export_web = args.export_web
    export_images = args.export_images
    if args.sync_web:
        export_web = ROOT / "web" / "MSAdBlocker.Web" / "wwwroot" / "dl"
        export_images = ROOT / "web" / "MSAdBlocker.Web" / "wwwroot" / "images"

    res = build_all(
        offline=args.offline,
        dev=args.dev,
        budget_scale=args.budget,
        skip_compile=args.skip_compile,
        key_path=args.key_path,
        export_web=export_web,
        export_images=export_images,
        base_url=args.base_url,
    )
    meta = res["metadata"]
    print(f"Build succeeded! (offline={args.offline}, dev={args.dev})")
    print(f"Static enabled DNR rules: {meta['totalEnabledStaticRules']}")
    for rs in meta["rulesets"]:
        print(
            f"  - {rs['id']}: {rs['networkRuleCount']} DNR | "
            f"{rs['cosmeticGenericCount']} generic + {rs['cosmeticDomainCount']} domain cosmetic "
            f"[{rs['source']}]"
        )
    chrome_info = res["targets"]["chrome"]
    firefox_info = res["targets"]["firefox"]
    print(f"Packaged chrome ZIP: {chrome_info['zip']} ({chrome_info['zipBytes'] / 1024:.1f} KB)")
    print(f"Packaged chrome CRX3: {chrome_info['crx']} ({chrome_info['crxBytes'] / 1024:.1f} KB) [id={chrome_info['extensionId']}]")
    print(f"Packaged firefox ZIP: {firefox_info['zip']} ({firefox_info['zipBytes'] / 1024:.1f} KB)")
    print(f"Packaged firefox XPI: {firefox_info['xpi']} ({firefox_info['xpiBytes'] / 1024:.1f} KB) [gecko={firefox_info['geckoId']}]")
    print(f"Generated updates.xml: {res['updatesXml']}")
    if res.get("webExportDir"):
        print(f"Exported web packages to: {res['webExportDir']}")


if __name__ == "__main__":
    main()
