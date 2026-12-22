"""Unit tests for scripts/compile_filters.py."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import compile_filters as cf  # noqa: E402


class TestNetworkRuleParser(unittest.TestCase):
    def test_basic_domain_block(self) -> None:
        rule = cf.parse_network_rule("||ads.example.com^", 1)
        self.assertIsNotNone(rule)
        self.assertEqual(rule["id"], 1)
        self.assertEqual(rule["priority"], 1)
        self.assertEqual(rule["action"], {"type": "block"})
        self.assertEqual(rule["condition"]["urlFilter"], "||ads.example.com^")
        self.assertNotIn("webtransport", rule["condition"]["resourceTypes"])
        self.assertNotIn("webbundle", rule["condition"]["resourceTypes"])
        self.assertEqual(cf.validate_dnr_rule(rule), [])

    def test_options_script_image_third_party_domain_important(self) -> None:
        rule = cf.parse_network_rule(
            "||tracker.example.net^$script,image,third-party,domain=news.com|~local.test,important",
            7,
        )
        self.assertIsNotNone(rule)
        self.assertEqual(rule["priority"], 3)
        self.assertEqual(rule["condition"]["domainType"], "thirdParty")
        self.assertEqual(sorted(rule["condition"]["resourceTypes"]), ["image", "script"])
        self.assertEqual(rule["condition"]["initiatorDomains"], ["news.com"])
        self.assertEqual(rule["condition"]["excludedInitiatorDomains"], ["local.test"])
        self.assertEqual(cf.validate_dnr_rule(rule), [])

    def test_exception_rule_priority(self) -> None:
        rule = cf.parse_network_rule("@@||good.example.com^$script", 2)
        self.assertIsNotNone(rule)
        self.assertEqual(rule["action"]["type"], "allow")
        self.assertEqual(rule["priority"], 2)
        self.assertEqual(cf.validate_dnr_rule(rule), [])

    def test_document_exception_allow_all_requests(self) -> None:
        rule = cf.parse_network_rule("@@||example.org^$document", 3)
        self.assertIsNotNone(rule)
        self.assertEqual(rule["action"]["type"], "allowAllRequests")
        self.assertEqual(rule["condition"]["resourceTypes"], ["main_frame", "sub_frame"])
        self.assertEqual(rule["priority"], 2)
        self.assertEqual(cf.validate_dnr_rule(rule), [])

    def test_removeparam_redirect(self) -> None:
        rule = cf.parse_network_rule("*$removeparam=utm_source|fbclid", 4)
        self.assertIsNotNone(rule)
        self.assertEqual(rule["action"]["type"], "redirect")
        self.assertEqual(
            rule["action"]["redirect"]["transform"]["queryTransform"]["removeParams"],
            ["utm_source", "fbclid"],
        )
        self.assertNotIn("urlFilter", rule["condition"])
        self.assertEqual(rule["condition"]["resourceTypes"], ["main_frame", "sub_frame"])
        self.assertEqual(cf.validate_dnr_rule(rule), [])

    def test_all_modifier_maps_to_safe_resource_types(self) -> None:
        rule = cf.parse_network_rule("||malware-example.com^$all", 9)
        self.assertIsNotNone(rule)
        self.assertEqual(rule["action"], {"type": "block"})
        self.assertEqual(set(rule["condition"]["resourceTypes"]), set(cf.SAFE_RESOURCE_TYPES))
        self.assertNotIn("webtransport", rule["condition"]["resourceTypes"])
        self.assertNotIn("webbundle", rule["condition"]["resourceTypes"])
        self.assertEqual(cf.validate_dnr_rule(rule), [])

    def test_seed_priority_and_allow_cap(self) -> None:
        spec = cf.FilterSpec(
            ruleset_id="ruleset_ads",
            name="Test",
            group="Test",
            description="Test",
            filter_ids=(),
            default_enabled=True,
            budget=20,
        )
        seed = "\n".join([
            "||doubleclick.net^",
            "##.adsbygoogle",
            '##[id^="google_ads_iframe"]',
            "##.cookie-banner",
        ])
        upstream = "\n".join(
            [f"@@||allowed-{i}.example.com^" for i in range(50)]
            + [f"||ad-{i}.example.com^" for i in range(30)]
        )
        dnr_rules, cosmetic_bundle, _, _ = cf._compile_ruleset_text(
            spec, upstream, budget_scale=1.0, seed_text=seed
        )
        self.assertEqual(len(dnr_rules), 20)
        self.assertTrue(
            any(
                r["action"]["type"] == "block"
                and r["condition"].get("urlFilter") == "||doubleclick.net^"
                for r in dnr_rules
            )
        )
        allow_count = sum(1 for r in dnr_rules if r["action"]["type"] in ("allow", "allowAllRequests"))
        self.assertLessEqual(allow_count, 2)
        for sel in (".adsbygoogle", '[id^="google_ads_iframe"]', ".cookie-banner"):
            self.assertIn(sel, cosmetic_bundle["generic"])

    def test_rejects_unsupported_and_regex_rules(self) -> None:
        samples = [
            "||example.com^$replace=/foo/bar/",
            "||example.com^$csp=script-src 'none'",
            "/^https?:\\/\\/ads\\..*/",
            "||example.com/путь/ad.js",
            "||example.com^$redirect=noopjs",
            "||example.com^$badfilter",
            "*$removeparam=/^utm_.*/",
            "! comment line",
            "example.com##.ad",
        ]
        for line in samples:
            with self.subTest(line=line):
                self.assertIsNone(cf.parse_network_rule(line, 1))

    def test_rejects_invalid_url_filters_and_exception_markers(self) -> None:
        samples = [
            "||*.exaapi.com^",
            "@@||*optout$domain=smartadserver.com",
            "||*status",
            "|",
            "||",
            "|||",
            "||example.com/has space",
            "titulky.com#@%#//scriptlet('ubo-set', 'xmxalr', '')",
            "example.com#@$#.ad { display: none; }",
            "example.com#$?#.ad { display: none; }",
        ]
        for line in samples:
            with self.subTest(line=line):
                self.assertIsNone(cf.parse_network_rule(line, 1))


class TestCosmeticAndScriptletParsers(unittest.TestCase):
    def test_generic_cosmetic(self) -> None:
        res = cf.parse_cosmetic_rule("##.adsbygoogle")
        self.assertIsNotNone(res)
        self.assertEqual(res["include_domains"], [])
        self.assertFalse(res["is_exception"])
        self.assertEqual(res["selector"], ".adsbygoogle")
        self.assertIsNone(res["procedural"])

    def test_domain_and_exception_cosmetic(self) -> None:
        res = cf.parse_cosmetic_rule("a.com,b.org##.banner")
        self.assertEqual(res["include_domains"], ["a.com", "b.org"])
        self.assertFalse(res["is_exception"])

        exc = cf.parse_cosmetic_rule("a.com#@#.keep-me")
        self.assertEqual(exc["include_domains"], ["a.com"])
        self.assertTrue(exc["is_exception"])

    def test_procedural_has_text(self) -> None:
        res = cf.parse_cosmetic_rule("example.com#?#.card:has-text(Sponsored)")
        self.assertIsNotNone(res)
        self.assertEqual(res["procedural"], {"selector": ".card", "text": "Sponsored"})

    def test_scriptlet_parsing(self) -> None:
        sc = cf.parse_scriptlet_rule("example.com#%#//scriptlet('set-constant', 'canRunAds', 'true')")
        self.assertIsNotNone(sc)
        self.assertEqual(sc["include_domains"], ["example.com"])
        self.assertEqual(sc["name"], "set-constant")
        self.assertEqual(sc["args"], ["canRunAds", "true"])

        ubo = cf.parse_scriptlet_rule("example.com##+js(abort-on-property-read, adBlock)")
        self.assertIsNotNone(ubo)
        self.assertEqual(ubo["name"], "abort-on-property-read")
        self.assertEqual(ubo["args"], ["adBlock"])

        unsupported = cf.parse_scriptlet_rule("example.com#%#//scriptlet('nonexistent-scriptlet')")
        self.assertIsNone(unsupported)


class TestCompileAllOffline(unittest.TestCase):
    def test_offline_compile_budget_and_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            meta = cf.compile_all(
                out_dir=tmp_path / "rules",
                cache_dir=tmp_path / "empty_cache",
                seed_path=ROOT / "filters" / "fallback-seed.txt",
                builtin_scriptlets_path=ROOT / "filters" / "builtin-scriptlets.json",
                offline=True,
                budget_scale=1.0,
            )
            self.assertLessEqual(meta["totalEnabledStaticRules"], 28000)
            self.assertEqual(len(meta["rulesets"]), 5)

            for rs in meta["rulesets"]:
                p = tmp_path / "rules" / f"{rs['id']}.json"
                self.assertTrue(p.exists())
                rules = json.loads(p.read_text(encoding="utf-8"))
                self.assertGreater(len(rules), 0)
                ids = set()
                for r in rules:
                    self.assertEqual(cf.validate_dnr_rule(r), [], f"Invalid rule in {rs['id']}: {r}")
                    self.assertNotIn(r["id"], ids)
                    ids.add(r["id"])

            # Ensure scriptlet-rules.json contains youtube-ad-skip
            sc = json.loads((tmp_path / "rules" / "scriptlet-rules.json").read_text(encoding="utf-8"))
            yt = sc["domains"].get("youtube.com", [])
            self.assertTrue(any(e["name"] == "youtube-ad-skip" for e in yt))

    def test_validate_rejects_chrome_only_resource_type(self) -> None:
        bad = {
            "id": 1,
            "priority": 1,
            "action": {"type": "block"},
            "condition": {"urlFilter": "||x.com^", "resourceTypes": ["webtransport"]},
        }
        self.assertTrue(cf.validate_dnr_rule(bad))

    def test_validate_rejects_invalid_url_filters(self) -> None:
        bad_filters = [
            "||*.exaapi.com^",
            "||*optout",
            "||",
            "|",
            "||example.com/a b",
        ]
        for uf in bad_filters:
            with self.subTest(urlFilter=uf):
                bad = {
                    "id": 1,
                    "priority": 1,
                    "action": {"type": "block"},
                    "condition": {"urlFilter": uf, "resourceTypes": ["script"]},
                }
                self.assertTrue(cf.validate_dnr_rule(bad))


if __name__ == "__main__":
    unittest.main()
