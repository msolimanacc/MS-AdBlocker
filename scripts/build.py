#!/usr/bin/env python3
"""Cross-browser MV3 packager & validator for MS-AdBlocker (Chrome & Firefox)."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import zipfile
from pathlib import Path
from typing import Any

from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import compile_filters  # noqa: E402
import generate_icons  # noqa: E402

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
        m["browser_specific_settings"] = {
            "gecko": {
                "id": "ms-adblocker@local",
                "strict_min_version": "128.0",
            }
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

    for bad in MV2_FORBIDDEN_KEYS:
        if bad in m:
            errors.append(f"{target}: forbidden MV2 key {bad}")

    bg = m.get("background", {})
    if target == "chrome" and "service_worker" not in bg:
        errors.append("chrome: background.service_worker missing")
    if target == "firefox":
        if "scripts" not in bg:
            errors.append("firefox: background.scripts missing")
        gecko_id = m.get("browser_specific_settings", {}).get("gecko", {}).get("id")
        if not gecko_id:
            errors.append("firefox: browser_specific_settings.gecko.id missing")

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
        if not (dist_dir / rel_path).exists():
            errors.append(f"{target}: missing action default_icon {rel_path}")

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


def build_all(
    offline: bool = False,
    dev: bool = False,
    budget_scale: float = 1.0,
    skip_compile: bool = False,
) -> dict[str, Any]:
    src_dir = ROOT / "src"
    dist_root = ROOT / "dist"
    dist_root.mkdir(parents=True, exist_ok=True)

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

    return results


def main() -> None:
    parser = argparse.ArgumentParser(description="Build MS-AdBlocker for Chrome and Firefox.")
    parser.add_argument("--offline", action="store_true", help="Compile filters offline.")
    parser.add_argument("--dev", action="store_true", help="Include declarativeNetRequestFeedback.")
    parser.add_argument("--budget", type=float, default=1.0, help="Scale factor for static budgets.")
    parser.add_argument("--skip-compile", action="store_true", help="Reuse existing src/rules.")
    args = parser.parse_args()

    res = build_all(
        offline=args.offline,
        dev=args.dev,
        budget_scale=args.budget,
        skip_compile=args.skip_compile,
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
    for target, info in res["targets"].items():
        kb = info["zipBytes"] / 1024
        print(f"Packaged {target}: {info['zip']} ({kb:.1f} KB)")


if __name__ == "__main__":
    main()
