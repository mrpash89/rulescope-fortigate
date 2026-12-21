"""Shared rows for offline impact reports in the terminal and browser."""
from __future__ import annotations

from html import escape

from .confidence import summary
from .safety import clean_multiline
from .ui import CONTROLS, CSS, THEME_HEAD, THEME_JS, html_open

LIMITS = ("Configuration estimate only. Routing, policy order and runtime state can change reachability. "
          "Exposure rows describe modeled publications. A missing row does not prove closure.")


def _target(r: dict) -> str:
    if r["policyid"] is not None:
        return f"#{r['policyid']}"
    return r.get("object") or r.get("kind") or "Device"


def _values(fields: dict) -> str:
    return " / ".join(f"{k} = {', '.join(map(str, v)) if isinstance(v, list) else v}" for k, v in fields.items())


def _metrics(d: dict) -> list:
    return [(len(d["new_findings"]), "New or escalated findings"), (len(d["new_exposures"]), "New exposure rows"),
            (len(d["affected_policy_ids"]), "Affected policies"), (len(d["coverage_lost"]), "Coverage gaps added")]


def _sections(d: dict):
    notes = d["warnings"] + d["comparison_notes"]
    yield "Review notes", ["Scope and evidence"], [(s,) for s in notes]
    for key, title in (("new_findings", "New or escalated findings"),
                       ("unverified_findings", "Findings without comparable evidence")):
        yield title, ["Severity", "Change", "Target", "Check", "Detail"], [
            (f["severity"].upper(), f["change"], _target(f), f["check"], f["detail"]) for f in d[key]]
    for key, title in (("new_exposures", "New exposure rows"), ("changed_exposures", "Changed exposures"),
                       ("unverified_exposures", "Exposure rows without comparable evidence"),
                       ("removed_exposures", "Exposure rows no longer observed")):
        yield title, ["Target", "Service", "External", "Internal", "Source", "Changes"], [
            (_target(r), r["service"], r["external"], r["internal"], r["source"], ", ".join(r.get("reasons", [])))
            for r in d[key]]
    for key, title in (("source_changes", "Source scope"), ("service_changes", "Policy services")):
        yield title, ["Policy", "Change", "Approved", "Proposed"], [
            (_target(r), r["change"] + (" via object" if r["via_object"] else ""),
             _values(r["before"]), _values(r["after"])) for r in d[key]]
    yield "Change alerts", ["Review"], [(a,) for a in d["alerts"]]
    yield "Field changes", ["Item", "Change", "Field", "Approved", "Proposed"], [
        (f"{r['type']} {r['name']}", r["change"], field, str(a), str(b))
        for r in d["changes"] for field, a, b in (r["changes"] or [("", "", "")])]
    yield "Audit confidence", ["Input", "Evidence", "Limitations"], [
        (k.title(), summary(d[k]["confidence"]), " ".join(d[k]["confidence"]["gaps"]))
        for k in ("approved", "proposed")]


def _identity(d: dict) -> str:
    return f"{d['device'] or 'FortiGate'} / {d['vdom']} | {d['approved']['version']} -> {d['proposed']['version']}"


def _policies(d: dict) -> str:
    return "Affected policy IDs: " + (", ".join(f"#{i}" for i in d["affected_policy_ids"]) or "none")


def render_text(d: dict) -> str:
    lines = ["Pre-change impact | " + _identity(d), LIMITS,
             " | ".join(f"{name}: {n}" for n, name in _metrics(d)), _policies(d)]
    for title, headers, rows in _sections(d):
        if rows:
            lines.extend(("", title, " | ".join(headers)))
            lines.extend(" | ".join(row) for row in rows)
    return clean_multiline("\n".join(lines))


def render_html(d: dict, palette: str = "harbor") -> str:
    cards = "".join(f'<div><div class="n">{n}</div><div class="l">{name}</div></div>' for n, name in _metrics(d))
    sections = []
    for title, headers, rows in _sections(d):
        if not rows:
            continue
        head = "".join(f"<th>{h}</th>" for h in headers)
        body = "".join("<tr>" + "".join(f"<td>{escape(v)}</td>" for v in row) + "</tr>" for row in rows)
        sections.append(f'<section><h2>{title}</h2><div class="tw"><table><thead><tr>{head}</tr></thead>'
                        f'<tbody>{body}</tbody></table></div></section>')
    return (f"{html_open(palette)}<head><meta charset=utf-8>"
            "<meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<title>Pre-change impact | {escape(_identity(d))}</title>{THEME_HEAD}<style>{CSS}"
            ".kpis{grid-template-columns:repeat(auto-fit,minmax(155px,1fr))}td{overflow-wrap:anywhere}"
            "</style></head><body><div class=wrap><header class=top><div>"
            '<div class=kicker>RuleScope / Pre-change impact</div>'
            f"<h1>{escape(_identity(d))}</h1></div><div class=page-tools>{CONTROLS}</div></header>"
            f"<p>{LIMITS}</p><div class=kpis>{cards}</div><p><b>{escape(_policies(d))}</b></p>"
            f"{''.join(sections)}</div>{THEME_JS}</body></html>")
