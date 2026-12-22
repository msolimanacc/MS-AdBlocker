"""Tests for pure-Python CRX3 signing, XPI packaging, updates.xml, and web export."""

from __future__ import annotations

import json
import re
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build  # noqa: E402
import pack_crx  # noqa: E402


class TestPackCrx(unittest.TestCase):
    def _make_sample_zip(self, path: Path, manifest: dict) -> None:
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("manifest.json", json.dumps(manifest))
            zf.writestr("hello.txt", "ms-adblocker")

    def test_crx3_pack_verify_and_deterministic_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            zip_path = tmp_dir / "ext.zip"
            key_path = tmp_dir / "test-key.pem"
            crx1 = tmp_dir / "ext1.crx"
            crx2 = tmp_dir / "ext2.crx"

            self._make_sample_zip(
                zip_path,
                {"manifest_version": 3, "name": "TestExt", "version": "1.2.3"},
            )

            info1 = pack_crx.pack_crx3(zip_path, crx1, key_path)
            info2 = pack_crx.pack_crx3(zip_path, crx2, key_path)

            self.assertEqual(info1["extensionId"], info2["extensionId"])
            self.assertRegex(info1["extensionId"], re.compile(r"^[a-p]{32}$"))

            raw = crx1.read_bytes()
            self.assertEqual(raw[:4], b"Cr24")
            self.assertEqual(int.from_bytes(raw[4:8], "little"), 3)

            verified = pack_crx.verify_crx3(crx1)
            self.assertTrue(verified["valid"])
            self.assertEqual(verified["version"], 3)
            self.assertEqual(verified["extensionId"], info1["extensionId"])
            self.assertEqual(verified["extensionVersion"], "1.2.3")

            # Tampering with payload must fail signature verification
            tampered = tmp_dir / "tampered.crx"
            tampered_bytes = bytearray(raw)
            tampered_bytes[-1] ^= 0xFF
            tampered.write_bytes(bytes(tampered_bytes))
            with self.assertRaises(Exception):
                pack_crx.verify_crx3(tampered)

    def test_xpi_requires_gecko_id_and_navbar(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            good_zip = tmp_dir / "good.zip"
            bad_zip = tmp_dir / "bad.zip"
            missing_dcp_zip = tmp_dir / "missing_dcp.zip"
            self._make_sample_zip(
                good_zip,
                {
                    "manifest_version": 3,
                    "name": "MS-AdBlocker",
                    "version": "1.0.0",
                    "action": {"default_area": "navbar"},
                    "browser_specific_settings": {
                        "gecko": {
                            "id": "ms-adblocker@local",
                            "data_collection_permissions": {"required": ["none"]},
                        }
                    },
                },
            )
            self._make_sample_zip(
                bad_zip,
                {
                    "manifest_version": 3,
                    "name": "MS-AdBlocker",
                    "version": "1.0.0",
                    "browser_specific_settings": {"gecko": {"id": "ms-adblocker@local"}},
                },
            )
            self._make_sample_zip(
                missing_dcp_zip,
                {
                    "manifest_version": 3,
                    "name": "MS-AdBlocker",
                    "version": "1.0.0",
                    "action": {"default_area": "navbar"},
                    "browser_specific_settings": {"gecko": {"id": "ms-adblocker@local"}},
                },
            )

            xpi_info = pack_crx.pack_xpi(good_zip, tmp_dir / "good.xpi")
            self.assertEqual(xpi_info["geckoId"], "ms-adblocker@local")

            with self.assertRaises(ValueError):
                pack_crx.pack_xpi(bad_zip, tmp_dir / "bad.xpi")
            with self.assertRaises(ValueError):
                pack_crx.pack_xpi(missing_dcp_zip, tmp_dir / "missing_dcp.xpi")

    def test_updates_xml_is_valid_gupdate(self) -> None:
        ext_id = "a" * 32
        xml_text = pack_crx.generate_updates_xml(
            ext_id, "1.0.0", "https://example.com/dl/chrome/ms-adblocker-chrome.crx"
        )
        root = ET.fromstring(xml_text)
        self.assertEqual(root.attrib.get("protocol"), "2.0")
        app = root.find("{http://www.google.com/update2/response}app")
        self.assertIsNotNone(app)
        self.assertEqual(app.attrib.get("appid"), ext_id)
        chk = app.find("{http://www.google.com/update2/response}updatecheck")
        self.assertIsNotNone(chk)
        self.assertEqual(chk.attrib.get("version"), "1.0.0")

    def test_export_web_populates_all_browser_folders_and_checksums(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            dl_dir = tmp_dir / "dl"
            img_dir = tmp_dir / "images"
            key_path = tmp_dir / "build-key.pem"

            res = build.build_all(
                offline=True,
                dev=False,
                budget_scale=1.0,
                skip_compile=True,
                key_path=key_path,
                export_web=dl_dir,
                export_images=img_dir,
            )

            catalog_path = dl_dir / "catalog.json"
            self.assertTrue(catalog_path.exists())
            self.assertFalse((dl_dir / "updates.xml").exists())  # served dynamically by MVC controller
            self.assertTrue((dl_dir / "chrome" / "updates.xml").exists())
            self.assertTrue((img_dir / "icon-32.png").exists())
            self.assertTrue((img_dir / "icon-128.png").exists())

            catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
            self.assertEqual(catalog["extensionId"], res["targets"]["chrome"]["extensionId"])

            expected_browsers = {"chrome", "edge", "brave", "opera", "firefox", "safari"}
            actual_browsers = {b["id"] for b in catalog["browsers"]}
            self.assertEqual(actual_browsers, expected_browsers)

            for browser in catalog["browsers"]:
                for slot in ("primary", "fallback"):
                    art = browser.get(slot)
                    if not art:
                        continue
                    rel = art["relativePath"].removeprefix("dl/")
                    artifact_path = dl_dir / rel
                    self.assertTrue(artifact_path.exists(), f"Missing {artifact_path}")
                    self.assertEqual(artifact_path.stat().st_size, art["sizeBytes"])
                    self.assertEqual(pack_crx.sha256_file(artifact_path), art["sha256"])


if __name__ == "__main__":
    unittest.main()
