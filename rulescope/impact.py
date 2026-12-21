"""Offline pre-change review. No collection, remediation or advisory lookups."""
from __future__ import annotations

import copy
import json
from collections import defaultdict
from typing import Any, Dict, Optional

from . import checks, confidence, diff, model
from .catalog import SEVERITY_ORDER
from .resolve import Resolver
from .safety import clean_tree

Record = Dict[str, Any]


def load(path: str, vdom: Optional[str] = None) -> Record:
    with open(path, encoding="utf-8-sig") as fh:
        text = fh.read()
    if not text.lstrip().startswith(("{", "[")):
        return model.from_config(text, vdom or "root")
    snap = clean_tree(json.loads(text))
    if (not isinstance(snap, dict) or not isinstance(snap.get("policies"), list)
            or not isinstance(snap.get("device"), dict) or "findings" in snap or not snap.get("collected_at")):
        raise ValueError("Expected a RuleScope snapshot or FortiOS backup")
    if vdom and snap["device"].get("vdom") != vdom:
        raise ValueError("Snapshot does not match --vdom")
    return model.upgrade(snap)


def _dependencies(snap: Record, changes: list) -> dict:
    """Walk group membership backwards once per namespace, including exclusions and cycles."""
    affected = defaultdict(set)
    for labels, tables, fields in (
        ({"Address", "Address group", "VIP", "VIP group"}, ("addrgrps", "vipgrps"), ("srcaddr", "dstaddr")),
        ({"Service", "Service group"}, ("servicegrps",), ("service",)),
        ({"Zone", "Interface"}, ("zones", "sdwan_zones"), ("srcintf", "dstintf")),
    ):
        parents = defaultdict(set)
        for table in tables:
            for name, group in snap.get(table, {}).items():
                members = (group if isinstance(group, list) else
                           group.get("member", []) + group.get("exclude-member", []))
                for member in members:
                    parents[member].add(name)
        todo = [o["name"] for o in changes if o["type"] in labels and
                (not o["changes"] or any(k != "comment" for k, _, _ in o["changes"]))]
        changed = set()
        while todo:
            name = todo.pop()
            if name not in changed:
                changed.add(name)
                todo.extend(parents[name])
        for p in snap["policies"]:
            for field in fields:
                if changed.intersection(p[field]):
                    affected[p["policyid"]].add(field)
    return affected


def _direction(old: Any, new: Any) -> str:
    if old.tokens or new.tokens:
        return "changed"
    if new.covers(old) and not old.covers(new):
        return "widened"
    if old.covers(new) and not new.covers(old):
        return "narrowed"
    return "changed"


def _scope_changes(old: Record, new: Record, affected: dict) -> tuple:
    resolvers = Resolver(old), Resolver(new)
    previous = {p["policyid"]: p for p in old["policies"]}
    sources, services = [], {}
    for p in new["policies"]:
        pid = p["policyid"]
        q = previous.get(pid)
        if not q:
            continue
        for field in ("srcaddr", "service"):
            negate = field + "-negate"
            prefix = "internet-service-src" if field == "srcaddr" else "internet-service"
            keys = {k for k in set(p) | set(q) if k.startswith(prefix) and
                    (field == "srcaddr" or not k.startswith("internet-service-src"))}
            keys.update((field, negate))
            indirect = field in affected.get(pid, ())
            if not indirect and all(q.get(k) == p.get(k) for k in keys):
                continue
            a, b = (r.addresses(rule[field]) if field == "srcaddr" else r.services(rule[field])
                    for r, rule in zip(resolvers, (q, p)))
            direction = _direction(a, b)
            if any(rule.get(k) == "enable" for rule in (q, p) for k in (negate, prefix)):
                direction = "changed"
            elif field == "srcaddr" and a.is_full != b.is_full:
                direction = "widened" if b.is_full else "narrowed"
            item = {"policyid": pid, "change": direction, "via_object": indirect,
                    "before": {k: q.get(k) for k in sorted(keys) if k == field or q.get(k) != p.get(k)},
                    "after": {k: p.get(k) for k in sorted(keys) if k == field or q.get(k) != p.get(k)}}
            if field == "srcaddr":
                sources.append(item)
            else:
                services[pid] = item
    return sources, services


def _exposures(result: Record) -> dict:
    fields = ("kind", "policyid", "external", "internal", "service", "source", "source_kind", "severity")
    return {tuple(row[k] for k in fields[:5]): {k: row[k] for k in fields}
            for row in result["exposure"] if not row["source"].startswith("blocked by local-in #")}


def _risks(before: Record, after: Record) -> tuple:
    # Usage and subscription status are observations, independent of a proposed config.
    excluded = {"UNUSED", "UNUSED_DENY", "STALE", "LICENSE_EXPIRED"}
    prior = {checks.finding_key(f): f for f in before["findings"]}
    common = set(before["evaluated"]).intersection(after["evaluated"])
    policies_missing = any("policy" in r["confidence"]["unavailable_tables"] for r in (before, after))
    introduced, uncertain = [], []
    for f in after["findings"]:
        if f["check"] in excluded:
            continue
        old = prior.get(checks.finding_key(f))
        if old and SEVERITY_ORDER[old["severity"]] <= SEVERITY_ORDER[f["severity"]]:
            continue
        item = {k: f.get(k) for k in ("severity", "check", "policyid", "object", "title", "detail")}
        item.update(change="escalated" if old else "new", previous_severity=old["severity"] if old else None)
        if not old and (f["check"] not in common or (policies_missing and f["policyid"] is not None)):
            item["change"] = "unverified"
            uncertain.append(item)
        else:
            introduced.append(item)
    return introduced, uncertain


def analyze(approved: Record, proposed: Record) -> Record:
    old, new = (model.upgrade(copy.deepcopy(s)) for s in (approved, proposed))
    for field in ("serial", "vdom"):
        a, b = old["device"].get(field), new["device"].get(field)
        if a and b and a != b:
            raise ValueError(f"Cannot compare different device {field} values")
    for snap in (old, new):
        if len({p["policyid"] for p in snap["policies"]}) != len(snap["policies"]):
            raise ValueError("Duplicate policy IDs make this comparison ambiguous")
    if new["source"] == "config":
        for key in ("wan_override", "wan_exclude"):
            if not new.get(key):
                new[key] = old.get(key)
    d = diff.diff_snapshots(old, dict(new, change_log=[]))
    # Compare time-dependent checks at the same instant to exclude elapsed time alone.
    old["collected_at"] = new["collected_at"]
    before, after = checks.analyze(old), checks.analyze(new)
    comparison = confidence.compare(before, after)
    risks, uncertain = _risks(before, after)
    affected = _dependencies(old, d["objects"])
    for pid, fields in _dependencies(new, d["objects"]).items():
        affected[pid].update(fields)
    sources, services = _scope_changes(old, new, affected)
    prior, current = _exposures(before), _exposures(after)
    missing = set(before["confidence"]["unavailable_tables"]) | set(after["confidence"]["unavailable_tables"])
    uncertain_kinds = set()
    if missing.intersection({"policy", "vip", "vipgrp", "service_custom", "service_group", "zone"}):
        uncertain_kinds.add("Rule")
    if "local_in" in missing:
        uncertain_kinds.add("Management")
    if "phase1" in missing:
        uncertain_kinds.add("IPsec")
    if "vpn_ssl" in missing:
        uncertain_kinds.add("SSL-VPN")
    if "interface" in missing:
        uncertain_kinds.update(("Rule", "Management", "SSL-VPN", "IPsec"))
    unverified_rows = []
    for rows, other, side in ((prior, current, "approved"), (current, prior, "proposed")):
        for key, row in rows.items():
            if row["kind"] in uncertain_kinds and key not in other:
                unverified_rows.append(dict(row, reasons=[f"observed only in {side} input"]))
    added, changed = [], []
    for key, row in current.items():
        if key not in prior:
            if row["kind"] not in uncertain_kinds:
                added.append(row)
            continue
        pid = row["policyid"]
        reasons = []
        if prior[key]["source"] != row["source"] or "srcaddr" in affected.get(pid, ()):
            reasons.append("source")
        if pid in services:
            reasons.append("service " + services[pid]["change"])
        if "dstaddr" in affected.get(pid, ()):
            reasons.append("destination")
        if reasons:
            changed.append(dict(row, previous_source=prior[key]["source"], reasons=reasons))
    removed = [v for k, v in prior.items() if k not in current and v["kind"] not in uncertain_kinds]
    fields = []
    ids = set(affected)
    if "policy" in missing:
        d["uncompared"].append("Policy")
        d["policies"] = {}
    for action, policies in d["policies"].items():
        for entry in policies:
            rule = entry["policy"] if action == "modified" else entry
            pid = rule["policyid"]
            ids.add(pid)
            fields.append({"type": "Policy", "name": str(pid), "change": action,
                           "changes": entry.get("changes", [])})
    fields.extend({k: obj[k] for k in ("type", "name", "change", "changes")} for obj in d["objects"])
    ids.update(r["policyid"] for r in added + removed + changed + risks + uncertain + unverified_rows
               if r["policyid"] is not None)
    warnings = []
    if old["device"].get("hostname") != new["device"].get("hostname"):
        warnings.append("Hostnames differ. Confirm both inputs describe the same device.")
    if d["uncompared"]:
        warnings.append("Tables excluded from the diff: " + ", ".join(d["uncompared"]))
    if d["old"]["version"] != d["new"]["version"]:
        warnings.append("FortiOS versions differ. Defaults and lifecycle checks may change.")
    return {
        "tool": "rulescope", "report": "impact", "device": d["device"], "vdom": new["device"].get("vdom"),
        "approved": dict(d["old"], confidence=before["confidence"], wan=before["wan_interfaces"]),
        "proposed": dict(d["new"], confidence=after["confidence"], wan=after["wan_interfaces"]),
        "affected_policy_ids": sorted(ids), "new_exposures": added, "changed_exposures": changed,
        "unverified_exposures": unverified_rows,
        "removed_exposures": removed, "source_changes": sources, "service_changes": list(services.values()),
        "new_findings": risks, "unverified_findings": uncertain, "changes": fields, "alerts": d["alerts"],
        "warnings": warnings, **comparison,
    }


def exit_code(result: Record, severity: Optional[str], fail_on_loss: bool) -> int:
    if severity and any(SEVERITY_ORDER[f["severity"]] <= SEVERITY_ORDER[severity] for f in result["new_findings"]):
        return 2
    return 3 if fail_on_loss and result["coverage_lost"] else 0
