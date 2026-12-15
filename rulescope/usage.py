"""Import per-policy usage (hit counts) from outside the FortiGate.

Hit counters on the box reset at every reboot. Logs in a SIEM or FortiAnalyzer usually
cover a longer, known window, and offline audits have no counters at all. Accepted inputs:

  * CSV   - columns policyid, hits[, last_used][, first_used][, bytes]; header names are
            matched loosely (policy_id, "Policy ID", hit_count, count, last_seen ...).
  * JSON  - the FortiGate's own /api/v2/monitor/firewall/policy response (or its "results" list)
  * JSON  - an OpenSearch / Elasticsearch terms aggregation on the policy-id field
            (Wazuh indexer, Graylog, Elastic): buckets[].key = policy id, doc_count = hits,
            optional max sub-aggregation on the timestamp = last use.

Only explicit counts are evidence. Missing rows can also mean a truncated export,
a filter, a different VDOM or an unavailable log source.
"""
from __future__ import annotations

import csv
import datetime as _dt
import io
import json
import os
from typing import Any, Dict, List, Optional, Tuple

Usage = Dict[str, Dict[str, int]]

_ALIASES = {
    "policyid": {"policyid", "policy_id", "policy", "id", "policyid_keyword", "data_policyid", "key"},
    "hit_count": {"hit_count", "hits", "hitcount", "count", "sessions", "doc_count", "total"},
    "last_used": {"last_used", "last_hit", "lastseen", "last_seen", "last", "max_timestamp", "latest"},
    "first_used": {"first_used", "first_hit", "first_seen", "first", "min_timestamp", "earliest"},
    "bytes": {"bytes", "total_bytes", "sum_bytes"},
}


def _norm(h: str) -> str:
    return "".join(c if c.isalnum() else "_" for c in h.strip().lower()).strip("_")


def to_epoch(v: Any) -> int:
    """Epoch seconds from int/float (s, ms, us, ns) or ISO-like date strings. 0 if unknown."""
    if v is None or v == "":
        return 0
    if isinstance(v, (int, float)) or (isinstance(v, str) and v.strip().replace(".", "", 1).isdigit()):
        n = float(v)
        for limit, div in ((1e17, 1e9), (1e14, 1e6), (1e11, 1e3)):
            if n > limit:
                return int(n / div)
        return int(n)
    s = str(v).strip().replace("/", "-")
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    for cand in (s, s.replace(" ", "T", 1)):
        try:
            d = _dt.datetime.fromisoformat(cand)
            if d.tzinfo is None:
                d = d.replace(tzinfo=_dt.timezone.utc)
            return int(d.timestamp())
        except ValueError:
            continue
    raise ValueError(f"cannot parse date '{v}' (use epoch or YYYY-MM-DD[ HH:MM[:SS]])")


def _add(out: Usage, pid: Any, hits: Any, last: Any = None, first: Any = None, nbytes: Any = None) -> None:
    def count(value: Any, field: str) -> int:
        # Do not truncate fractional values, round large IDs or turn blanks into zero.
        raw = str(value).strip()
        if raw.endswith(".0"):
            raw = raw[:-2]
        if not raw.isascii() or not raw.isdigit():
            raise ValueError(f"usage data needs a non-negative integer {field}")
        return int(raw)

    key = str(count(pid, "policy ID"))
    total = count(hits, "hit count")
    e = out.setdefault(key, {"hit_count": 0, "bytes": 0, "last_used": 0, "first_used": 0})
    e["hit_count"] += total
    e["bytes"] += count(nbytes or 0, "byte count")
    lu = to_epoch(last)
    e["last_used"] = max(e["last_used"], lu)
    fu = to_epoch(first)
    if fu and (not e["first_used"] or fu < e["first_used"]):
        e["first_used"] = fu


def _from_csv(text: str) -> Usage:
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    rows = list(csv.reader(io.StringIO(text), dialect))
    if not rows:
        raise ValueError("empty usage export")
    header = [_norm(h) for h in rows[0]]
    col: Dict[str, int] = {}
    for field, names in _ALIASES.items():
        for i, h in enumerate(header):
            if h in names and field not in col:
                col[field] = i
    if "policyid" not in col or "hit_count" not in col:
        raise ValueError(f"CSV needs a policy id and a hit count column; found headers {rows[0]}")
    out: Usage = {}
    for r in rows[1:]:
        if not r:
            continue
        if len(r) <= max(col.values()):
            raise ValueError("incomplete usage CSV row")
        g = lambda f: r[col[f]] if f in col else None  # noqa: E731
        _add(out, g("policyid"), g("hit_count"), g("last_used"), g("first_used"), g("bytes"))
    return out


def _find_buckets(obj: Any) -> Optional[List[Dict[str, Any]]]:
    if not isinstance(obj, dict):
        return None
    if "buckets" in obj:
        if (not isinstance(obj["buckets"], list) or obj.get("sum_other_doc_count", 0) != 0
                or obj.get("doc_count_error_upper_bound", 0) != 0):
            raise ValueError("incomplete usage aggregation, export all policy buckets")
        return obj["buckets"]
    for value in obj.values():
        found = _find_buckets(value)
        if found is not None:
            return found
    return None


def _sub_value(bucket: Dict[str, Any], kind: str) -> Any:
    for k, v in bucket.items():
        if isinstance(v, dict) and "value" in v:
            name = k.lower()
            if (kind == "last" and any(t in name for t in ("last", "max", "latest"))) or \
               (kind == "first" and any(t in name for t in ("first", "min", "earliest"))):
                return v.get("value_as_string") or v.get("value")
    return None


def _from_json(obj: Any) -> Usage:
    out: Usage = {}
    rows = obj
    if isinstance(obj, dict):
        shards = obj.get("_shards", {})
        if (obj.get("error") or obj.get("status", "success") != "success" or obj.get("timed_out")
                or obj.get("http_status", 200) not in (200, "200") or obj.get("limit_reached")
                or not isinstance(shards, dict) or shards.get("failed", 0) != 0):
            raise ValueError("usage request failed or returned incomplete results")
        buckets = _find_buckets(obj.get("aggregations", obj))
        if buckets is not None:
            for b in buckets:
                if not isinstance(b, dict):
                    raise ValueError("invalid policy bucket")
                _add(out, b.get("key"), b.get("doc_count"), _sub_value(b, "last"), _sub_value(b, "first"))
            return out
        rows = obj.get("results")
    if not isinstance(rows, list):
        raise ValueError("expected policy counters or a usage aggregation")
    for r in rows:
        if not isinstance(r, dict):
            raise ValueError("invalid policy counter row")
        _add(out, r.get("policyid"), r.get("hit_count", r.get("hits")), r.get("last_used"),
             r.get("first_used"), r.get("bytes"))
    return out


def load(path: str) -> Usage:
    with open(path, encoding="utf-8-sig", errors="replace") as fh:
        text = fh.read()
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        return _from_json(json.loads(text))
    return _from_csv(text)


def apply(snap: Dict[str, Any], usage: Usage, source: str, since: Optional[int] = None) -> Tuple[int, int]:
    """Replace the snapshot's hit data. Returns (policies with data, policies left unknown)."""
    ids = {str(p["policyid"]) for p in snap["policies"]}
    hits = {k: v for k, v in usage.items() if k in ids}
    unknown = len(ids) - len(hits)
    snap["hits"] = hits
    snap["explicit_usage"] = True
    snap["usage_source"] = f"import:{os.path.basename(source)}"
    snap["counter_since"] = since
    snap["notes"].append(
        f"Usage imported from {os.path.basename(source)}: {len(hits)} policies with recorded counts. "
        f"{unknown} policies have unknown usage and are excluded from zero-hit checks.")
    return len(hits), unknown
