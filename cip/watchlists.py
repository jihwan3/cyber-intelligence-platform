"""Watchlist B (core technology) matching and alias handling.

Matching uses structured product data only (CPE, CNA 'affected', KEV
vendor/product). Free-text descriptions are not matched.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Iterable

from .config import ROOT

CONFIG_DIR = ROOT / "config"


@dataclass(frozen=True)
class Tech:
    area: str
    name: str
    cpe: tuple[str, ...]
    names: tuple[re.Pattern, ...]


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


@lru_cache(maxsize=8)
def load_technologies(path: str | None = None) -> tuple[str, tuple[Tech, ...]]:
    doc = _load_json(Path(path) if path else CONFIG_DIR / "core_technologies.json")
    techs = tuple(Tech(t["area"], t["name"], tuple(p.lower() for p in t.get("cpe", [])),
                       tuple(re.compile(n, re.I) for n in t.get("names", [])))
                  for t in doc["technologies"])
    return doc.get("version", "unversioned"), techs


def load_policy(path: str | None = None) -> tuple[dict, str]:
    p = Path(path) if path else CONFIG_DIR / "risk_policy.json"
    raw = p.read_bytes()
    pol = json.loads(raw)
    canon = json.dumps({k: v for k, v in pol.items() if not k.startswith("_")}, sort_keys=True).encode()
    return pol, hashlib.sha256(canon).hexdigest()[:16]


def load_aliases(path: str | None = None) -> dict[str, list[dict]]:
    """cve_id -> list of verified alias entries. Unverified aliases link to no CVE."""
    doc = _load_json(Path(path) if path else CONFIG_DIR / "aliases.json")
    out: dict[str, list[dict]] = {}
    for a in doc["aliases"]:
        if a.get("status") != "verified":
            continue
        for c in a.get("cves", []):
            out.setdefault(c, []).append({"alias": a["alias"], "evidence": a.get("evidence"),
                                          "name_origin": a.get("name_origin")})
    return out


def products_of(cpes_json: str | None, affected_json: str | None,
                kev_vendor: str | None = None, kev_product: str | None = None) -> tuple[set[str], set[str]]:
    """Returns ({'vendor:product' from CPE}, {'vendor product' free-text names})."""
    cpe_vp, names = set(), set()
    for c in json.loads(cpes_json or "[]"):
        parts = c.split(":")
        if len(parts) > 4:
            cpe_vp.add(f"{parts[3]}:{parts[4]}".lower())
    for blk in json.loads(affected_json or "[]") if affected_json else []:
        for a in (blk.get("affectedData") if isinstance(blk, dict) and "affectedData" in blk else [blk]):
            if isinstance(a, dict) and (a.get("vendor") or a.get("product")):
                names.add(f"{a.get('vendor') or ''} {a.get('product') or ''}".strip().lower())
    if kev_vendor or kev_product:
        names.add(f"{kev_vendor or ''} {kev_product or ''}".strip().lower())
    return cpe_vp, names


def match_detail(cpe_vp: Iterable[str], names: Iterable[str], techs: tuple[Tech, ...]) -> list[tuple[Tech, str]]:
    """Each hit carries its evidence (the CPE vendor:product or product name that matched).
    Note: NVD CPE lists include vendors that *bundle* a component (e.g. Log4j inside
    other vendors' products), so a hit means 'NVD lists this technology as affected'."""
    cpe_vp, names = sorted(cpe_vp), sorted(names)
    hits = []
    for t in techs:
        ev = next((f"CPE {vp}" for vp in cpe_vp for pat in t.cpe if fnmatch.fnmatchcase(vp, pat)), None) \
            or next((f"제품명 '{n}'" for n in names for rx in t.names if rx.search(n)), None)
        if ev:
            hits.append((t, ev))
    return hits


def match(cpe_vp: Iterable[str], names: Iterable[str], techs: tuple[Tech, ...]) -> list[Tech]:
    return [t for t, _ in match_detail(cpe_vp, names, techs)]
