"""Evidence behind an audit. Confidence is independent of the security grade."""
from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List

Record = Dict[str, Any]


def assess(snap: Record, result: Record, skipped: List[int]) -> Record:
    enabled = sorted(p["policyid"] for p in snap["policies"] if p["status"] == "enable")
    counted, dated = result["usage_count_ids"], set(result["usage_date_ids"])
    undated = sorted(i for i in counted if i not in dated and snap["hits"][str(i)].get("hit_count"))
    bp = result["practices"]
    unknown = sorted(i["id"] for i in bp["items"] if i["status"] == "unknown")
    missing = set(snap.get("unread") or [])
    missing.update(k for k in ("admins", "api_users") if snap.get(k) is None)
    missing.update(k for k in ("global", "settings") if not snap.get(k))
    if snap.get("references_complete") is False or any(
            s.startswith(("Some object references are unknown.", "Ambiguous legacy object counts excluded."))
            for s in snap.get("notes", [])):
        missing.add("object references")
    settings = sorted(snap.get("unavailable_settings") or [])
    limits = list(snap.get("coverage_limits") or [])
    if "coverage_limits" not in snap:  # pre-0.5 snapshots
        limits = [s for s in snap.get("notes", []) if s.startswith(("Not analyzed:", "This VDOM runs in NGFW",
                                                                   "Central NAT is enabled:"))]
    adv = result["firmware"]["advisories"]
    gaps = list(limits)
    if missing:
        gaps.append("Unavailable tables: " + ", ".join(sorted(missing)))
    if settings:
        gaps.append("Unread settings: " + ", ".join(settings))
    if not result["wan_interfaces"]:
        gaps.append("No WAN identified. Check interface roles or specify --wan.")
    limited = bool(gaps) or bool(enabled and len(skipped) == len(enabled))
    if skipped:
        gaps.append("Match checks skipped for " + ", ".join(f"#{i}" for i in skipped))
    if len(counted) < len(enabled):
        gaps.append("Missing hit counts. Supply usage data for unused-rule checks.")
    if undated:
        gaps.append(f"{len(undated)} used policies lack valid last-use dates.")
    if unknown:
        gaps.append(f"{len(unknown)} practices lack evidence. See the best-practice checklist.")
    if not adv.get("checked"):
        gaps.append("Firmware advisories were not checked.")
    elif adv.get("stale_days") is not None:
        gaps.append("Firmware advisory data is stale.")
    return {
        "level": "Limited" if limited else "Partial" if gaps else "High",
        "enabled_ids": enabled, "usage_known": len(counted), "usage_dated": len(dated),
        "used_without_date_ids": undated, "match_assessed": len(enabled) - len(skipped),
        "match_skipped_ids": sorted(skipped), "unavailable_tables": sorted(missing),
        "unavailable_settings": settings, "limits": limits, "gaps": gaps,
        "practices_assessed": bp["assessed"], "practices_unknown": unknown,
        "advisories_current": bool(adv.get("checked") and adv.get("stale_days") is None),
    }


def _missing(r: Record) -> set:
    c = r["confidence"]
    missing = {"table " + x for x in c["unavailable_tables"]}
    missing.update("settings " + x for x in c["unavailable_settings"])
    missing.update("practice " + x for x in c["practices_unknown"])
    missing.update(c["limits"])
    if not c["advisories_current"]:
        missing.add("current firmware advisories")
    if not r["wan_interfaces"]:
        missing.add("WAN detection")
    return missing


def _scope(r: Record) -> tuple:
    source = (r.get("usage_source") or "").split(":", 1)[0]
    return (sorted(r["evaluated"]), sorted(r["wan_interfaces"]), r["stale_days"], source,
            r.get("counter_since"), r["device"].get("vdom"), r["device"].get("serial"))


def signature(r: Record) -> str:
    """Compact, conservative comparison against the previous fleet run."""
    parts = [_scope(r), sorted(_missing(r)), r["confidence"]["match_skipped_ids"],
             sorted(r["usage_count_ids"]), sorted(r["usage_date_ids"])]
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()


def compare(before: Record, after: Record) -> Record:
    required = ("confidence", "evaluated", "usage_count_ids", "usage_date_ids", "policy_coverage_complete")
    if any(r.get(k) is None for r in (before, after) for k in required):
        return {"score_comparable": None, "coverage_lost": [], "coverage_gained": [],
                "comparison_notes": ["Baseline lacks confidence data. Reanalyze its snapshot."]}
    a, b = before["confidence"], after["confidence"]
    lost, gained = _missing(after) - _missing(before), _missing(before) - _missing(after)
    common = set(a["enabled_ids"]) & set(b["enabled_ids"])
    for name, x, y in (
        ("hit counts", set(before["usage_count_ids"]), set(after["usage_count_ids"])),
        ("last-use dates", set(before["usage_date_ids"]), set(after["usage_date_ids"])),
        ("match checks", common - set(a["match_skipped_ids"]), common - set(b["match_skipped_ids"])),
    ):
        for changes, ids in ((lost, common & (x - y)), (gained, common & (y - x))):
            if ids:
                changes.add(name + " for " + ", ".join(f"#{i}" for i in sorted(ids)))
    # Account for unsupported matches entering or leaving the enabled policy set.
    added = set(b["match_skipped_ids"]) - set(a["enabled_ids"])
    if added:
        lost.add("match checks for new policies " + ", ".join(f"#{i}" for i in sorted(added)))
    removed = set(a["match_skipped_ids"]) - set(b["enabled_ids"])
    if removed:
        gained.add("unsupported policies no longer enabled " + ", ".join(f"#{i}" for i in sorted(removed)))
    notes = []
    if _scope(before) != _scope(after):
        notes.append("Evaluated checks, device, WAN scope or usage window differ.")
    if lost:
        notes.append("Coverage lost: " + ", ".join(sorted(lost)))
    if gained:
        notes.append("Coverage gained: " + ", ".join(sorted(gained)))
    return {"score_comparable": not notes, "coverage_lost": sorted(lost), "coverage_gained": sorted(gained),
            "comparison_notes": notes}


def summary(c: Record) -> str:
    n = len(c["enabled_ids"])
    return (f"Audit confidence: {c['level']} | usage known {c['usage_known']}/{n} enabled | "
            f"last-use dates {c['usage_dated']} | match checks {c['match_assessed']}/{n} | "
            f"practices assessed {c['practices_assessed']}/{c['practices_assessed'] + len(c['practices_unknown'])}")
