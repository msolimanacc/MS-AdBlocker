"""Build validation tests for dist/chrome and dist/firefox MV3 packages."""

from __future__ import annotations

import json
import sys
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build  # noqa: E402


class TestBuildOutput(unittest.TestCase):
    def test_offline_build_produces_valid_chrome_and_firefox_packages(self) -> None:
        res = build.build_all(offline=True, dev=False, budget_scale=1.0)
        self.assertIn("chrome", res["targets"])
        self.assertIn("firefox", res["targets"])
        self.assertLessEqual(res["metadata"]["totalEnabledStaticRules"], 28000)

        chrome_dir = Path(res["targets"]["chrome"]["dir"])
        firefox_dir = Path(res["targets"]["firefox"]["dir"])

        self.assertEqual(build.validate_dist(chrome_dir, "chrome"), [])
        self.assertEqual(build.validate_dist(firefox_dir, "firefox"), [])

        chrome_manifest = json.loads((chrome_dir / "manifest.json").read_text(encoding="utf-8"))
        firefox_manifest = json.loads((firefox_dir / "manifest.json").read_text(encoding="utf-8"))

        self.assertEqual(chrome_manifest["manifest_version"], 3)
        self.assertGreater(len(chrome_manifest["description"]), 0)
        self.assertLessEqual(len(chrome_manifest["description"]), 132)
        self.assertEqual(chrome_manifest["background"]["service_worker"], "background/service-worker.js")
        self.assertNotIn("default_area", chrome_manifest.get("action", {}))
        self.assertNotIn("declarativeNetRequestFeedback", chrome_manifest["permissions"])

        self.assertEqual(firefox_manifest["manifest_version"], 3)
        self.assertGreater(len(firefox_manifest["description"]), 0)
        self.assertLessEqual(len(firefox_manifest["description"]), 132)
        self.assertEqual(firefox_manifest["background"]["scripts"], ["background/service-worker.js"])
        self.assertEqual(firefox_manifest["action"]["default_area"], "navbar")
        self.assertEqual(firefox_manifest["browser_specific_settings"]["gecko"]["id"], "ms-adblocker@local")
        self.assertEqual(firefox_manifest["browser_specific_settings"]["gecko"]["strict_min_version"], "140.0")
        self.assertEqual(
            firefox_manifest["browser_specific_settings"]["gecko"]["data_collection_permissions"],
            {"required": ["none"]},
        )
        self.assertEqual(firefox_manifest["browser_specific_settings"]["gecko_android"]["strict_min_version"], "142.0")
        self.assertNotIn("declarativeNetRequestFeedback", firefox_manifest["permissions"])

        stats_js = (firefox_dir / "background" / "stats-log.js").read_text(encoding="utf-8")
        self.assertIn('"/icons/icon-16.png"', stats_js)
        self.assertNotIn('"icons/icon-16.png"', stats_js)

        self.assertTrue(Path(res["targets"]["chrome"]["crx"]).exists())
        self.assertTrue(Path(res["targets"]["firefox"]["xpi"]).exists())
        self.assertTrue(Path(res["updatesXml"]).exists())
        self.assertTrue((ROOT / "dist" / "catalog.json").exists())

        for target in ("chrome", "firefox"):
            zip_path = Path(res["targets"][target]["zip"])
            self.assertTrue(zip_path.exists())
            with zipfile.ZipFile(zip_path, "r") as zf:
                names = zf.namelist()
                self.assertIn("manifest.json", names)
                self.assertIn("icons/icon-128.png", names)
                self.assertIn("content/cosmetic.js", names)
                self.assertIn("content/scriptlets-main.js", names)
                self.assertIn("content/picker.js", names)
                self.assertIn("popup/popup.html", names)
                self.assertIn("options/options.html", names)
                self.assertIn("log/log.html", names)

    def test_dev_build_includes_dnr_feedback(self) -> None:
        base = json.loads((ROOT / "src" / "manifest.base.json").read_text(encoding="utf-8"))
        dev_m = build.build_manifest(base, "chrome", dev=True)
        prod_m = build.build_manifest(base, "chrome", dev=False)
        self.assertIn("declarativeNetRequestFeedback", dev_m["permissions"])
        self.assertNotIn("declarativeNetRequestFeedback", prod_m["permissions"])


if __name__ == "__main__":
    unittest.main()
