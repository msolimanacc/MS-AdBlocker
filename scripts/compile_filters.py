#!/usr/bin/env python3
"""Download and compile official AdGuard/ABP filter lists into cross-browser MV3 assets."""

from __future__ import annotations

import argparse
import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Cross-browser safe DNR resource types (excludes Chrome-only webtransport/webbundle)
SAFE_RESOURCE_TYPES: tuple[str, ...] = (
    "main_frame",
    "sub_frame",
    "stylesheet",
    "script",
    "image",
    "font",
    "object",
    "xmlhttprequest",
    "ping",
    "csp_report",
    "media",
    "websocket",
    "other",
)
SAFE_RESOURCE_TYPE_SET = set(SAFE_RESOURCE_TYPES)
SUBRESOURCE_DEFAULT_TYPES: tuple[str, ...] = tuple(
    t for t in SAFE_RESOURCE_TYPES if t != "main_frame"
)

RESOURCE_TYPE_MAP: dict[str, str] = {
    "script": "script",
    "image": "image",
    "stylesheet": "stylesheet",
    "css": "stylesheet",
    "xmlhttprequest": "xmlhttprequest",
    "xhr": "xmlhttprequest",
    "subdocument": "sub_frame",
    "sub_frame": "sub_frame",
    "frame": "sub_frame",
    "media": "media",
    "font": "font",
    "object": "object",
    "object-subrequest": "object",
    "ping": "ping",
    "beacon": "ping",
    "websocket": "websocket",
    "other": "other",
    "csp_report": "csp_report",
    "document": "main_frame",
    "doc": "main_frame",
    "main_frame": "main_frame",
    "popup": "main_frame",
}

UNSUPPORTED_MODIFIERS: set[str] = {
    "replace",
    "csp",
    "badfilter",
    "stealth",
    "network",
    "jsinject",
    "elemhide",
    "generichide",
    "specifichide",
    "header",
    "cookie",
    "permissions",
    "hls",
    "jsonprune",
    "content",
    "extension",
    "urlblock",
    "empty",
    "mp4",
    "to",
    "denyallow",
    "method",
    "app",
    "cname",
    "uritransform",
}

SUPPORTED_SCRIPTLETS: set[str] = {
    "set-constant",
    "abort-on-property-read",
    "abort-on-property-write",
    "prevent-window-open",
    "json-prune",
    "remove-attr",
    "remove-class",
    "prevent-setTimeout",
    "prevent-setInterval",
    "youtube-ad-skip",
}

UNSUPPORTED_COSMETIC_PSEUDO_RE = re.compile(
    r":(?:has-text|-abp-contains|contains|-abp-properties|xpath|matches-css|"
    r"matches-css-before|matches-css-after|matches-attr|matches-property|"
    r"upward|remove|style|watch-attr|min-text-length|if|if-not)\b|\[\$[^\]]*\]"
)
PROCEDURAL_TEXT_RE = re.compile(
    r"^(?P<base>[^:]+):(?:has-text|-abp-contains|contains)\((?P<arg>.+)\)$"
)
DOMAIN_LABEL_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$"
)
SIMPLE_PARAM_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
SCRIPTLET_AG_RE = re.compile(r"^(?P<domains>[^#]*)#%#//scriptlet\((?P<args>.*)\)\s*$")
SCRIPTLET_UBO_RE = re.compile(r"^(?P<domains>[^#]*)##\+js\((?P<args>[^)]*)\)\s*$")
COSMETIC_RE = re.compile(r"^(?P<domains>[^#]*)(?P<sep>#@?\?#|#@?#)(?P<selector>.+)$")


@dataclass(frozen=True)
class FilterSpec:
    ruleset_id: str
    name: str
    group: str
    description: str
    filter_ids: tuple[int, ...]
    default_enabled: bool
    budget: int


FILTER_SPECS: tuple[FilterSpec, ...] = (
    FilterSpec(
        ruleset_id="ruleset_ads",
        name="AdGuard Base & Mobile Ads",
        group="Ad Blocking",
        description="Blocks banner ads, popups, video ads, and mobile ad networks.",
        filter_ids=(2, 11),
        default_enabled=True,
        budget=14000,
    ),
    FilterSpec(
        ruleset_id="ruleset_privacy",
        name="AdGuard Tracking & URL Tracking",
        group="Privacy",
        description="Blocks online trackers, analytics scripts, and strips URL tracking parameters.",
        filter_ids=(3, 17),
        default_enabled=True,
        budget=6000,
    ),
    FilterSpec(
        ruleset_id="ruleset_annoyances",
        name="AdGuard Annoyances",
        group="Annoyances",
        description="Hides cookie notices, newsletter popups, app banners, and floating widgets.",
        filter_ids=(14,),
        default_enabled=True,
        budget=4000,
    ),
    FilterSpec(
        ruleset_id="ruleset_security",
        name="Malicious & Phishing Protection",
        group="Security",
        description="Blocks known malware, cryptojacking, scam, and phishing domains.",
        filter_ids=(208, 255),
        default_enabled=True,
        budget=4000,
    ),
    FilterSpec(
        ruleset_id="ruleset_social",
        name="AdGuard Social Media",
        group="Social Widgets",
        description="Blocks social media share widgets, like buttons, and embedded trackers.",
        filter_ids=(4,),
        default_enabled=False,
        budget=3000,
    ),
)

MAX_GENERIC_SELECTORS = 3000
MAX_DOMAIN_ENTRIES = 12000
MAX_SELECTORS_PER_DOMAIN = 60
ADGUARD_FILTER_URL = "https://filters.adtidy.org/extension/chromium/filters/{filter_id}.txt"


def _normalize_domain(raw: str) -> str | None:
    """Lowercase, strip, punycode-encode, and validate a hostname."""
    d = raw.strip().lower().strip(".")
    if not d or "*" in d or "/" in d or ":" in d or " " in d:
        return None
    if not d.isascii():
        try:
            d = d.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    if d == "localhost":
        return d
    if not DOMAIN_LABEL_RE.match(d):
        return None
    return d


def _is_valid_url_filter(uf: str) -> bool:
    """Validate DNR urlFilter against Chromium indexed_rule.cc and Firefox constraints."""
    if not isinstance(uf, str) or not uf or not uf.isascii():
        return False
    if uf.startswith("||*") or uf in ("|", "||", "|||"):
        return False
    if any(ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() for c in uf):
        return False
    return True


def _normalize_url_filter(pattern: str) -> str | None:
    """Normalize a DNR urlFilter pattern to strict ASCII; reject regexes."""
    p = pattern.strip()
    if not p:
        return None
    # Reject regex rules (/.../)
    if len(p) >= 2 and p.startswith("/") and p.endswith("/"):
        return None
    if p.startswith("||*") or p in ("|", "||", "|||"):
        return None
    if any(ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() for c in p):
        return None
    if p.isascii():
        return p

    # Attempt IDNA encoding on the host portion of domain-anchored rules
    prefix = ""
    rest = p
    for anchor in ("||", "|http://", "|https://"):
        if rest.startswith(anchor):
            prefix = anchor
            rest = rest[len(anchor):]
            break
    if prefix:
        # Split host from path/separator
        m = re.match(r"^([^/^:?#]+)(.*)$", rest)
        if m:
            host, tail = m.group(1), m.group(2)
            try:
                host_ascii = host.encode("idna").decode("ascii")
            except UnicodeError:
                return None
            candidate = prefix + host_ascii + tail
            if _is_valid_url_filter(candidate):
                return candidate
    return None


def _parse_metadata_headers(text: str) -> dict[str, str]:
    meta: dict[str, str] = {}
    for line in text.splitlines()[:40]:
        if not line.startswith("!"):
            continue
        for key in ("Title", "Version", "TimeUpdated", "Description"):
            prefix = f"! {key}:"
            if line.startswith(prefix):
                meta[key.lower()] = line[len(prefix):].strip()
    return meta


def parse_fallback_seed(seed_path: Path) -> dict[str, str]:
    """Split filters/fallback-seed.txt into per-ruleset text chunks."""
    sections: dict[str, list[str]] = {spec.ruleset_id: [] for spec in FILTER_SPECS}
    current = "ruleset_ads"
    marker_re = re.compile(r"^!\s*===\s*CATEGORY:\s*(\w+)\s*===\s*$")
    for line in seed_path.read_text(encoding="utf-8").splitlines():
        m = marker_re.match(line.strip())
        if m and m.group(1) in sections:
            current = m.group(1)
            continue
        sections[current].append(line)
    return {k: "\n".join(v) for k, v in sections.items()}


def fetch_filter_text(
    filter_id: int,
    cache_dir: Path,
    offline: bool = False,
) -> tuple[str, dict[str, str], str]:
    """Return (filter_text, header_meta, source) from network or local cache."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_file = cache_dir / f"filter_{filter_id}.txt"

    if not offline:
        url = ADGUARD_FILTER_URL.format(filter_id=filter_id)
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "MS-AdBlocker-Compiler/1.0 (+cross-browser-mv3)"},
        )
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:
                if resp.status == 200:
                    data = resp.read().decode("utf-8", errors="replace")
                    if len(data) > 100:
                        cache_file.write_text(data, encoding="utf-8")
                        return data, _parse_metadata_headers(data), "live"
        except (urllib.error.URLError, TimeoutError, OSError):
            pass

    if cache_file.exists():
        data = cache_file.read_text(encoding="utf-8", errors="replace")
        return data, _parse_metadata_headers(data), "cache"

    return "", {}, "missing"


def _split_network_modifiers(line: str) -> tuple[str, str]:
    """Split a network rule into (pattern, modifier_string) respecting regexes."""
    if "$" not in line:
        return line, ""
    # Find last '$' outside of regex literal or brackets
    idx = line.rfind("$")
    if idx == -1:
        return line, ""
    # If the part after '$' looks like an obvious URL query/path anchor, skip
    pattern = line[:idx]
    modifiers = line[idx + 1:]
    # Cosmetic rules are handled earlier, so '$' here is normally options
    if " " in modifiers:
        return "", ""
    return pattern, modifiers


def parse_network_rule(raw_line: str, rule_id: int) -> dict[str, Any] | None:
    """Parse one AdGuard/ABP network filter line into a cross-browser MV3 DNR rule."""
    line = raw_line.strip()
    if not line or line.startswith("!") or line.startswith("["):
        return None
    # Skip cosmetic, scriptlet, and HTML filtering rules
    if any(
        tok in line
        for tok in ("##", "#@#", "#?#", "#@?#", "#%#", "#@%#", "#$#", "#@$#", "#$?#", "#@$?#", "$$", "$@$")
    ):
        return None

    is_exception = False
    if line.startswith("@@"):
        is_exception = True
        line = line[2:].strip()

    pattern, mod_str = _split_network_modifiers(line)
    if not mod_str and "$" in line:
        return None

    # Parse modifiers
    include_types: set[str] = set()
    exclude_types: set[str] = set()
    initiator_domains: list[str] = []
    excluded_initiator_domains: list[str] = []
    domain_type: str | None = None
    is_case_sensitive = False
    is_important = False
    has_document = False
    remove_params: list[str] = []

    if mod_str:
        for raw_mod in mod_str.split(","):
            mod = raw_mod.strip()
            if not mod:
                continue
            negated = mod.startswith("~")
            core = mod[1:] if negated else mod
            if "=" in core:
                key, val = core.split("=", 1)
                key = key.strip().lower()
                val = val.strip()
            else:
                key, val = core.lower(), ""

            if key in UNSUPPORTED_MODIFIERS:
                return None

            if key == "redirect" or key == "redirect-rule":
                return None

            if key == "removeparam":
                if is_exception or negated or not val:
                    return None
                # Reject regex removeparam values
                if val.startswith("/") and val.endswith("/"):
                    return None
                for param in val.split("|"):
                    p = param.strip()
                    if not SIMPLE_PARAM_RE.match(p):
                        return None
                    if p not in remove_params:
                        remove_params.append(p)
                continue

            if key == "domain":
                if negated or not val:
                    return None
                for raw_d in val.split("|"):
                    d_neg = raw_d.startswith("~")
                    d_norm = _normalize_domain(raw_d[1:] if d_neg else raw_d)
                    if d_norm is None:
                        # If a rule contains regex/invalid domain, skip rule for safety
                        return None
                    if d_neg:
                        if d_norm not in excluded_initiator_domains:
                            excluded_initiator_domains.append(d_norm)
                    else:
                        if d_norm not in initiator_domains:
                            initiator_domains.append(d_norm)
                continue

            if key in ("third-party", "3p"):
                domain_type = "firstParty" if negated else "thirdParty"
                continue
            if key in ("first-party", "1p"):
                domain_type = "thirdParty" if negated else "firstParty"
                continue
            if key == "match-case":
                is_case_sensitive = not negated
                continue
            if key == "important":
                if not negated:
                    is_important = True
                continue
            if key == "all":
                if not negated:
                    include_types.update(SAFE_RESOURCE_TYPES)
                continue
            if key in ("document", "doc"):
                if not negated:
                    has_document = True
                continue
            if key in RESOURCE_TYPE_MAP:
                mapped = RESOURCE_TYPE_MAP[key]
                if negated:
                    exclude_types.add(mapped)
                else:
                    include_types.add(mapped)
                continue
            # Unknown modifier -> reject rather than miscompile
            return None

    # Normalize urlFilter
    url_filter: str | None = None
    if pattern and pattern != "*":
        url_filter = _normalize_url_filter(pattern)
        if url_filter is None:
            return None

    # Handle $removeparam -> redirect queryTransform rule
    if remove_params:
        condition: dict[str, Any] = {
            "resourceTypes": ["main_frame", "sub_frame"],
        }
        if url_filter:
            condition["urlFilter"] = url_filter
        if initiator_domains:
            condition["initiatorDomains"] = initiator_domains
        if excluded_initiator_domains:
            condition["excludedInitiatorDomains"] = excluded_initiator_domains
        if domain_type:
            condition["domainType"] = domain_type
        if is_case_sensitive:
            condition["isUrlFilterCaseSensitive"] = True
        rule = {
            "id": rule_id,
            "priority": 3 if is_important else 1,
            "action": {
                "type": "redirect",
                "redirect": {
                    "transform": {
                        "queryTransform": {
                            "removeParams": remove_params,
                        }
                    }
                },
            },
            "condition": condition,
        }
        return None if validate_dnr_rule(rule) else rule

    # Must have either a urlFilter or initiatorDomains to avoid blocking everything
    if not url_filter and not initiator_domains:
        return None

    # Handle @@$document -> allowAllRequests (only main_frame/sub_frame allowed!)
    if is_exception and has_document:
        condition = {
            "resourceTypes": ["main_frame", "sub_frame"],
        }
        if url_filter:
            condition["urlFilter"] = url_filter
        if initiator_domains:
            condition["initiatorDomains"] = initiator_domains
        if excluded_initiator_domains:
            condition["excludedInitiatorDomains"] = excluded_initiator_domains
        if domain_type:
            condition["domainType"] = domain_type
        rule = {
            "id": rule_id,
            "priority": 4 if is_important else 2,
            "action": {"type": "allowAllRequests"},
            "condition": condition,
        }
        return None if validate_dnr_rule(rule) else rule

    # Compute cross-browser safe resourceTypes
    if include_types:
        rtypes = [t for t in SAFE_RESOURCE_TYPES if t in include_types and t not in exclude_types]
    elif exclude_types:
        rtypes = [t for t in SUBRESOURCE_DEFAULT_TYPES if t not in exclude_types]
    else:
        rtypes = list(SUBRESOURCE_DEFAULT_TYPES)

    # Ensure strictly no empty resourceTypes
    if not rtypes:
        return None

    if is_exception:
        priority = 4 if is_important else 2
        action_type = "allow"
    else:
        priority = 3 if is_important else 1
        action_type = "block"

    condition = {"resourceTypes": rtypes}
    if url_filter:
        condition["urlFilter"] = url_filter
    if initiator_domains:
        condition["initiatorDomains"] = initiator_domains
    if excluded_initiator_domains:
        condition["excludedInitiatorDomains"] = excluded_initiator_domains
    if domain_type:
        condition["domainType"] = domain_type
    if is_case_sensitive:
        condition["isUrlFilterCaseSensitive"] = True

    rule = {
        "id": rule_id,
        "priority": priority,
        "action": {"type": action_type},
        "condition": condition,
    }
    return None if validate_dnr_rule(rule) else rule


def parse_cosmetic_rule(raw_line: str) -> dict[str, Any] | None:
    """Parse a cosmetic hiding/exception/procedural rule."""
    line = raw_line.strip()
    if not line or line.startswith("!") or "#%#" in line or "##+js(" in line:
        return None
    m = COSMETIC_RE.match(line)
    if not m:
        return None

    domains_raw = m.group("domains").strip()
    sep = m.group("sep")
    selector = m.group("selector").strip()
    if not selector or len(selector) > 300:
        return None

    is_exception = sep in ("#@#", "#@?#")
    is_extended = sep in ("#?#", "#@?#")

    include_domains: list[str] = []
    exclude_domains: list[str] = []
    if domains_raw:
        for raw_d in domains_raw.split(","):
            raw_d = raw_d.strip()
            if not raw_d:
                continue
            neg = raw_d.startswith("~")
            d_norm = _normalize_domain(raw_d[1:] if neg else raw_d)
            if d_norm is None:
                return None
            if neg:
                exclude_domains.append(d_norm)
            else:
                include_domains.append(d_norm)

    # Reject rules with unsupported AdGuard/uBO pseudo-classes except simple :has-text()
    procedural: dict[str, str] | None = None
    pm = PROCEDURAL_TEXT_RE.match(selector)
    if pm and not is_exception:
        base_sel = pm.group("base").strip()
        text_arg = pm.group("arg").strip()
        # Only support literal text strings (not regex /.../)
        if (
            base_sel
            and not UNSUPPORTED_COSMETIC_PSEUDO_RE.search(base_sel)
            and not (text_arg.startswith("/") and text_arg.endswith("/"))
        ):
            if (text_arg.startswith('"') and text_arg.endswith('"')) or (
                text_arg.startswith("'") and text_arg.endswith("'")
            ):
                text_arg = text_arg[1:-1]
            if text_arg and len(text_arg) <= 120:
                procedural = {"selector": base_sel, "text": text_arg}
    elif is_extended or UNSUPPORTED_COSMETIC_PSEUDO_RE.search(selector):
        return None

    return {
        "include_domains": include_domains,
        "exclude_domains": exclude_domains,
        "is_exception": is_exception,
        "selector": selector,
        "procedural": procedural,
    }


def _parse_scriptlet_args(raw: str) -> list[str]:
    """Parse quoted comma-separated scriptlet arguments."""
    args: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    escaped = False
    for ch in raw:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and quote is not None:
            escaped = True
            continue
        if quote is not None:
            if ch == quote:
                quote = None
            else:
                buf.append(ch)
            continue
        if ch in ("'", '"'):
            quote = ch
            continue
        if ch == ",":
            val = "".join(buf).strip()
            if val or args:
                args.append(val)
            buf = []
            continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail or (raw.strip().endswith(",")):
        args.append(tail)
    return args


def parse_scriptlet_rule(raw_line: str) -> dict[str, Any] | None:
    """Parse an AdGuard #%#//scriptlet(...) or uBO ##+js(...) line."""
    line = raw_line.strip()
    if not line or line.startswith("!"):
        return None
    m = SCRIPTLET_AG_RE.match(line) or SCRIPTLET_UBO_RE.match(line)
    if not m:
        return None

    domains_raw = m.group("domains").strip()
    args = _parse_scriptlet_args(m.group("args"))
    if not args:
        return None
    name = args[0].strip()
    if name.endswith(".js"):
        name = name[:-3]
    if name not in SUPPORTED_SCRIPTLETS:
        return None

    include_domains: list[str] = []
    exclude_domains: list[str] = []
    if domains_raw:
        for raw_d in domains_raw.split(","):
            raw_d = raw_d.strip()
            if not raw_d:
                continue
            neg = raw_d.startswith("~")
            d_norm = _normalize_domain(raw_d[1:] if neg else raw_d)
            if d_norm is None:
                return None
            if neg:
                exclude_domains.append(d_norm)
            else:
                include_domains.append(d_norm)

    if not include_domains:
        # Avoid applying untargeted third-party scriptlets globally
        return None

    return {
        "include_domains": include_domains,
        "exclude_domains": exclude_domains,
        "name": name,
        "args": args[1:],
    }


def validate_dnr_rule(rule: dict[str, Any]) -> list[str]:
    """Validate one DNR rule against Chrome & Firefox MV3 constraints."""
    errors: list[str] = []
    rid = rule.get("id")
    if not isinstance(rid, int) or isinstance(rid, bool) or rid < 1:
        errors.append(f"invalid id: {rid!r}")

    priority = rule.get("priority")
    if not isinstance(priority, int) or priority < 1:
        errors.append(f"invalid priority: {priority!r}")

    action = rule.get("action")
    if not isinstance(action, dict):
        return errors + ["missing action object"]
    atype = action.get("type")
    if atype not in {"block", "allow", "allowAllRequests", "redirect", "modifyHeaders", "upgradeScheme"}:
        errors.append(f"invalid action.type: {atype!r}")

    condition = rule.get("condition")
    if not isinstance(condition, dict):
        return errors + ["missing condition object"]

    if "urlFilter" in condition:
        uf = condition["urlFilter"]
        if not _is_valid_url_filter(uf):
            errors.append(f"invalid urlFilter: {uf!r}")

    if "resourceTypes" in condition:
        rtypes = condition["resourceTypes"]
        if not isinstance(rtypes, list) or not rtypes:
            errors.append("resourceTypes must be a non-empty list")
        else:
            for rt in rtypes:
                if rt not in SAFE_RESOURCE_TYPE_SET:
                    errors.append(f"unsupported cross-browser resourceType: {rt!r}")
            if atype == "allowAllRequests":
                invalid_allow_all = [rt for rt in rtypes if rt not in ("main_frame", "sub_frame")]
                if invalid_allow_all:
                    errors.append(f"allowAllRequests invalid resourceTypes: {invalid_allow_all}")
    elif atype == "allowAllRequests":
        errors.append("allowAllRequests requires resourceTypes")

    for dkey in (
        "initiatorDomains",
        "excludedInitiatorDomains",
        "requestDomains",
        "excludedRequestDomains",
    ):
        if dkey in condition:
            dlist = condition[dkey]
            if not isinstance(dlist, list) or not dlist:
                errors.append(f"{dkey} must be a non-empty list")
            else:
                for d in dlist:
                    if not isinstance(d, str) or _normalize_domain(d) != d:
                        errors.append(f"invalid domain in {dkey}: {d!r}")

    if atype == "redirect":
        redir = action.get("redirect", {})
        transform = redir.get("transform", {}) if isinstance(redir, dict) else {}
        if "query" in transform and "queryTransform" in transform:
            errors.append("redirect transform cannot specify both query and queryTransform")
        if "queryTransform" in transform:
            qt = transform["queryTransform"]
            rp = qt.get("removeParams", []) if isinstance(qt, dict) else []
            if not isinstance(rp, list) or not rp or any(not isinstance(p, str) or not p for p in rp):
                errors.append(f"invalid queryTransform.removeParams: {rp!r}")

    return errors


def _rank_network_rule(rule: dict[str, Any]) -> tuple[int, int, int, str]:
    """Rank higher-value rules first when fitting inside a static rule budget."""
    atype = rule["action"]["type"]
    prio = rule["priority"]
    uf = rule["condition"].get("urlFilter", "")
    if atype in ("allow", "allowAllRequests"):
        tier = 0
    elif prio >= 3:
        tier = 1
    elif atype == "redirect":
        tier = 2
    elif uf.startswith("||") and uf.endswith("^") and "/" not in uf:
        tier = 3
    elif uf.startswith("||"):
        tier = 4
    else:
        tier = 5
    return (tier, -prio, len(uf), uf)


def _dedupe_key(rule: dict[str, Any]) -> tuple[Any, ...]:
    c = rule["condition"]
    a = rule["action"]
    qt = ()
    if a["type"] == "redirect":
        qt = tuple(sorted(a.get("redirect", {}).get("transform", {}).get("queryTransform", {}).get("removeParams", [])))
    return (
        a["type"],
        c.get("urlFilter", ""),
        c.get("domainType", ""),
        tuple(sorted(c.get("initiatorDomains", []))),
        tuple(sorted(c.get("excludedInitiatorDomains", []))),
        qt,
    )


def _compile_ruleset_text(
    spec: FilterSpec,
    text: str,
    budget_scale: float,
    seed_text: str = "",
) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, list[dict[str, Any]]], dict[str, int]]:
    """Compile seed + upstream filter text into prioritized DNR rules, cosmetics, and scriptlets."""
    seen_keys: set[tuple[Any, ...]] = set()
    generic_hide: list[str] = []
    generic_seen: set[str] = set()
    domain_cosmetics: dict[str, dict[str, Any]] = {}
    scriptlet_map: dict[str, list[dict[str, Any]]] = {}
    stats = {"network_total": 0, "network_kept": 0, "cosmetic_kept": 0, "scriptlets_kept": 0, "skipped": 0}

    seed_rules: list[dict[str, Any]] = []
    broad_blocks: list[dict[str, Any]] = []
    scoped_blocks: list[dict[str, Any]] = []
    redirects: list[dict[str, Any]] = []
    allows: list[dict[str, Any]] = []

    temp_id = 1

    def ingest_chunk(chunk_text: str, is_seed: bool) -> None:
        nonlocal temp_id
        for line in chunk_text.splitlines():
            s = line.strip()
            if not s or s.startswith("!") or s.startswith("["):
                continue

            if "#%#//scriptlet(" in s or "##+js(" in s:
                sc = parse_scriptlet_rule(s)
                if sc:
                    entry = {"name": sc["name"], "args": sc["args"]}
                    for dom in sc["include_domains"]:
                        bucket = scriptlet_map.setdefault(dom, [])
                        if entry not in bucket and len(bucket) < 12:
                            bucket.append(entry)
                            stats["scriptlets_kept"] += 1
                else:
                    stats["skipped"] += 1
                continue

            if any(sep in s for sep in ("##", "#@#", "#?#", "#@?#")):
                cm = parse_cosmetic_rule(s)
                if cm:
                    if not cm["include_domains"]:
                        if not cm["is_exception"] and not cm["procedural"] and not cm["exclude_domains"]:
                            if cm["selector"] not in generic_seen and len(generic_hide) < MAX_GENERIC_SELECTORS:
                                generic_seen.add(cm["selector"])
                                generic_hide.append(cm["selector"])
                                stats["cosmetic_kept"] += 1
                    else:
                        for dom in cm["include_domains"]:
                            if dom not in domain_cosmetics and len(domain_cosmetics) >= MAX_DOMAIN_ENTRIES:
                                continue
                            bucket = domain_cosmetics.setdefault(dom, {"hide": [], "unhide": [], "procedural": []})
                            if cm["procedural"]:
                                if len(bucket["procedural"]) < 15 and cm["procedural"] not in bucket["procedural"]:
                                    bucket["procedural"].append(cm["procedural"])
                                    stats["cosmetic_kept"] += 1
                            elif cm["is_exception"]:
                                if len(bucket["unhide"]) < MAX_SELECTORS_PER_DOMAIN and cm["selector"] not in bucket["unhide"]:
                                    bucket["unhide"].append(cm["selector"])
                                    stats["cosmetic_kept"] += 1
                            else:
                                if len(bucket["hide"]) < MAX_SELECTORS_PER_DOMAIN and cm["selector"] not in bucket["hide"]:
                                    bucket["hide"].append(cm["selector"])
                                    stats["cosmetic_kept"] += 1
                else:
                    stats["skipped"] += 1
                continue

            rule = parse_network_rule(s, temp_id)
            if rule is None:
                stats["skipped"] += 1
                continue
            stats["network_total"] += 1
            key = _dedupe_key(rule)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            temp_id += 1

            if is_seed:
                seed_rules.append(rule)
                continue

            atype = rule["action"]["type"]
            cond = rule["condition"]
            if atype in ("allow", "allowAllRequests"):
                allows.append(rule)
            elif atype == "redirect":
                redirects.append(rule)
            elif not cond.get("initiatorDomains"):
                broad_blocks.append(rule)
            else:
                scoped_blocks.append(rule)

    # Always ingest curated seed FIRST so high-impact ads/trackers/cosmetics are guaranteed kept
    if seed_text:
        ingest_chunk(seed_text, is_seed=True)
    if text:
        ingest_chunk(text, is_seed=False)

    # Sort each bucket with highest-impact/broadest rules first
    broad_blocks.sort(key=_rank_network_rule)
    scoped_blocks.sort(key=_rank_network_rule)
    redirects.sort(key=_rank_network_rule)
    allows.sort(key=_rank_network_rule)

    budget = max(1, int(round(spec.budget * budget_scale)))
    selected: list[dict[str, Any]] = []

    # 1. Always keep core seed rules (up to budget)
    selected.extend(seed_rules[:budget])
    remaining = budget - len(selected)

    # 2. Allocate clean quotas so exceptions & removeparams never crowd out block rules:
    #    - Up to 80% of remaining budget -> broad (unscoped) block rules (e.g. ||doubleclick.net^)
    #    - Up to 10% -> high-value exception rules
    #    - Up to 5%  -> $removeparam redirects (Stealth Mode already handles core tracking params)
    #    - Remainder -> initiator-scoped block rules (then backfill from any bucket with spare rules)
    if remaining > 0:
        allow_cap = min(len(allows), max(1, int(remaining * 0.10)))
        redir_cap = min(len(redirects), max(1, int(remaining * 0.05)))
        broad_cap = min(len(broad_blocks), remaining - allow_cap - redir_cap)

        chosen_broad = broad_blocks[:broad_cap]
        chosen_allow = allows[:allow_cap]
        chosen_redir = redirects[:redir_cap]
        selected.extend(chosen_broad)
        selected.extend(chosen_allow)
        selected.extend(chosen_redir)

        rem2 = budget - len(selected)
        if rem2 > 0:
            chosen_scoped = scoped_blocks[:rem2]
            selected.extend(chosen_scoped)
            rem3 = budget - len(selected)
            # Backfill any unused budget from remaining broad blocks, then redirects, then allows
            if rem3 > 0:
                extra_pool = broad_blocks[broad_cap:] + redirects[redir_cap:] + allows[allow_cap:]
                selected.extend(extra_pool[:rem3])

    dnr_rules: list[dict[str, Any]] = []
    for idx, rule in enumerate(selected, start=1):
        new_rule = dict(rule)
        new_rule["id"] = idx
        dnr_rules.append(new_rule)

    stats["network_kept"] = len(dnr_rules)

    # Prune empty domain buckets
    pruned_domains = {
        dom: data
        for dom, data in domain_cosmetics.items()
        if data["hide"] or data["unhide"] or data["procedural"]
    }
    cosmetic_bundle = {
        "generic": generic_hide,
        "domains": pruned_domains,
    }
    return dnr_rules, cosmetic_bundle, scriptlet_map, stats


def compile_all(
    out_dir: Path,
    cache_dir: Path,
    seed_path: Path,
    builtin_scriptlets_path: Path,
    offline: bool = False,
    budget_scale: float = 1.0,
) -> dict[str, Any]:
    """Compile all 5 rulesets into out_dir and return metadata dictionary."""
    out_dir.mkdir(parents=True, exist_ok=True)
    seed_sections = parse_fallback_seed(seed_path)

    merged_scriptlets: dict[str, list[dict[str, Any]]] = {}
    if builtin_scriptlets_path.exists():
        builtin = json.loads(builtin_scriptlets_path.read_text(encoding="utf-8"))
        for dom, entries in builtin.get("domains", {}).items():
            merged_scriptlets[dom] = list(entries)

    metadata: dict[str, Any] = {
        "compiledAt": datetime.now(timezone.utc).isoformat(),
        "offline": offline,
        "budgetScale": budget_scale,
        "rulesets": [],
        "totalEnabledStaticRules": 0,
    }

    for spec in FILTER_SPECS:
        chunks: list[str] = []
        sources: list[str] = []
        versions: list[str] = []
        for fid in spec.filter_ids:
            text, hmeta, src = fetch_filter_text(fid, cache_dir, offline=offline)
            if text:
                chunks.append(text)
                sources.append(src)
                if hmeta.get("version"):
                    versions.append(hmeta["version"])

        seed_text = seed_sections.get(spec.ruleset_id, "")
        if seed_text and not sources:
            sources.append("seed")

        combined = "\n".join(chunks)
        dnr_rules, cosmetic_bundle, sc_map, stats = _compile_ruleset_text(
            spec, combined, budget_scale, seed_text=seed_text
        )

        # Merge scriptlets
        for dom, entries in sc_map.items():
            bucket = merged_scriptlets.setdefault(dom, [])
            for entry in entries:
                if entry not in bucket and len(bucket) < 16:
                    bucket.append(entry)

        # Write DNR JSON
        dnr_path = out_dir / f"{spec.ruleset_id}.json"
        dnr_path.write_text(json.dumps(dnr_rules, separators=(",", ":")), encoding="utf-8")

        # Write cosmetic JSON
        cos_path = out_dir / f"cosmetic_{spec.ruleset_id}.json"
        cos_path.write_text(json.dumps(cosmetic_bundle, separators=(",", ":")), encoding="utf-8")

        if spec.default_enabled:
            metadata["totalEnabledStaticRules"] += stats["network_kept"]

        metadata["rulesets"].append(
            {
                "id": spec.ruleset_id,
                "name": spec.name,
                "group": spec.group,
                "description": spec.description,
                "defaultEnabled": spec.default_enabled,
                "source": "+".join(sorted(set(sources))),
                "version": ", ".join(versions) if versions else "seed",
                "networkRuleCount": stats["network_kept"],
                "networkCandidates": stats["network_total"],
                "cosmeticGenericCount": len(cosmetic_bundle["generic"]),
                "cosmeticDomainCount": len(cosmetic_bundle["domains"]),
                "scriptletsKept": stats["scriptlets_kept"],
                "skippedLines": stats["skipped"],
                "budget": max(1, int(round(spec.budget * budget_scale))),
            }
        )

    sc_path = out_dir / "scriptlet-rules.json"
    sc_path.write_text(json.dumps({"domains": merged_scriptlets}, separators=(",", ":")), encoding="utf-8")

    meta_path = out_dir / "metadata.json"
    meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata


def main() -> None:
    parser = argparse.ArgumentParser(description="Compile AdGuard filters into MV3 rulesets.")
    parser.add_argument("--offline", action="store_true", help="Do not download from network.")
    parser.add_argument("--budget", type=float, default=1.0, help="Scale factor for rule budgets.")
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent
    meta = compile_all(
        out_dir=root / "src" / "rules",
        cache_dir=root / "filters" / "cache",
        seed_path=root / "filters" / "fallback-seed.txt",
        builtin_scriptlets_path=root / "filters" / "builtin-scriptlets.json",
        offline=args.offline,
        budget_scale=args.budget,
    )
    print(f"Compiled at {meta['compiledAt']} (offline={meta['offline']})")
    for rs in meta["rulesets"]:
        print(
            f"  - {rs['id']}: {rs['networkRuleCount']} DNR rules "
            f"(from {rs['networkCandidates']}), "
            f"{rs['cosmeticGenericCount']} generic + {rs['cosmeticDomainCount']} domain cosmetic "
            f"[{rs['source']}]"
        )
    print(f"Total default-enabled static DNR rules: {meta['totalEnabledStaticRules']}")


if __name__ == "__main__":
    main()
