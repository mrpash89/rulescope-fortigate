"""Offline audit evidence and pre-deployment review regressions."""
import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path

from rulescope import checks, cli, fleet, impact, impact_report, model, report

SAMPLE = Path(__file__).with_name("sample.conf")


def rule(snap, pid):
    return next(p for p in snap["policies"] if p["policyid"] == pid)


class ConfidenceTests(unittest.TestCase):
    def setUp(self):
        self.snap = impact.load(SAMPLE)

    def test_evidence_is_separate_from_grade(self):
        offline = checks.analyze(self.snap)
        self.assertEqual(offline["confidence"]["level"], "Partial")
        self.snap["hits"] = {str(p["policyid"]): {"hit_count": 0} for p in self.snap["policies"]}
        full = checks.analyze(self.snap, advisories={"fetched": 123, "cves": []})
        c = full["confidence"]
        self.assertEqual(c["level"], "High")
        self.assertEqual(c["usage_known"], full["stats"]["enabled"])
        self.assertEqual(c["usage_dated"], 0)
        self.assertEqual(c["gaps"], [])
        self.assertEqual(full["grade"], "F")
        stale = checks.analyze(self.snap, advisories={"fetched": 123, "cves": [], "stale_days": 35})
        self.assertEqual(stale["confidence"]["level"], "Partial")
        self.assertEqual(stale["score"], full["score"])

    def test_partial_usage_unknown_matches_and_unread_table(self):
        self.snap["hits"] = {"30": {"hit_count": 2, "last_used": 0}}
        self.snap["unread"] = ["local_in"]
        rule(self.snap, 30)["unsupported_match"] = None
        result = checks.analyze(self.snap)
        c = result["confidence"]
        self.assertEqual(c["level"], "Limited")
        self.assertEqual(c["match_skipped_ids"], [30])
        self.assertEqual(c["used_without_date_ids"], [30])
        self.assertEqual(c["unavailable_tables"], ["local_in"])
        self.assertIn("Audit confidence: Limited", report.console_summary(result))
        html = report.html_report(result, self.snap)
        self.assertIn('id="confidence"', html)
        self.assertIn("Match checks skipped for #30", html)

    def test_legacy_baseline_unknown_and_same_evidence_comparable(self):
        base = checks.analyze(self.snap)
        self.assertTrue(checks.compare(base, base)["score_comparable"])
        old = dict(base)
        old.pop("confidence")
        self.assertIsNone(checks.compare(base, old)["score_comparable"])
        now = checks.analyze(self.snap, stale_days=30, baseline=base)
        self.assertFalse(now["comparison"]["score_comparable"])
        self.assertIn("Baseline score comparable? No", report.html_report(now, self.snap))

    def test_same_count_different_policies(self):
        self.snap["hits"] = {"30": {"hit_count": 0}}
        base = checks.analyze(self.snap)
        self.snap["hits"] = {"32": {"hit_count": 0}}
        cmp = checks.analyze(self.snap, baseline=base)["comparison"]
        self.assertFalse(cmp["score_comparable"])
        self.assertIn("hit counts for #30", cmp["coverage_lost"])
        self.assertIn("hit counts for #32", cmp["coverage_gained"])

    def test_partial_backup_and_unsupported_tables(self):
        snap = model.from_config("config firewall proxy-policy\n edit 8\n next\nend\n")
        c = checks.analyze(snap)["confidence"]
        self.assertIn("global", c["unavailable_tables"])
        self.assertIn("proxy policies", " ".join(c["limits"]))
        self.assertEqual(c["level"], "Limited")

    def test_partial_api_collection(self):
        snap = model.from_api({"policy": {"results": []}, "address": {"results": [{"name": "lab"}]},
                               "cfg": {"system ntp": None}, "local_in": {"results": [], "limit_reached": True}})
        c = checks.analyze(snap)["confidence"]
        self.assertIn("local_in", c["unavailable_tables"])
        self.assertIn("system ntp", c["unavailable_settings"])
        self.assertIn("object references", c["unavailable_tables"])

    def test_fleet_history_and_dashboard(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inv = root / "devices.ini"
            inv.write_text(f"[sample]\nconfig = {SAMPLE.resolve()}\n", encoding="utf-8")
            for _ in range(2):
                data = fleet.run(fleet.load_inventory(str(inv)), str(root / "out"), str(root / "history"))
            row = data["devices"][0]
            self.assertEqual(row["status"], "ok", row.get("error"))
            self.assertEqual(row["confidence"]["level"], "Partial")
            self.assertTrue(row["trend_comparable"])
            self.assertIn("report.html#confidence", (root / "out/index.html").read_text(encoding="utf-8"))


class ImpactTests(unittest.TestCase):
    def setUp(self):
        self.before = impact.load(SAMPLE)
        self.after = copy.deepcopy(self.before)

    def test_existing_high_risk_does_not_fail_or_mutate_input(self):
        saved = copy.deepcopy(self.before)
        d = impact.analyze(self.before, self.after)
        for key in ("new_findings", "new_exposures", "changed_exposures", "affected_policy_ids", "changes"):
            self.assertEqual(d[key], [])
        self.assertEqual(impact.exit_code(d, "info", True), 0)
        self.assertEqual(saved, self.before)
        self.assertEqual(saved, self.after)

    def test_restricted_source_widened_and_severity_escalated(self):
        rule(self.before, 32)["srcaddr"] = ["Israel"]
        d = impact.analyze(self.before, self.after)
        self.assertEqual(d["affected_policy_ids"], [32])
        self.assertEqual(d["source_changes"][0]["change"], "widened")
        self.assertEqual(d["changed_exposures"][0]["previous_source"], "Countries: IL")
        risk = next(f for f in d["new_findings"] if f["check"] == "EXPOSED_RISKY")
        self.assertEqual((risk["change"], risk["previous_severity"]), ("escalated", "medium"))
        self.assertEqual(impact.exit_code(d, "high", False), 2)
        reverse = impact.analyze(self.after, self.before)
        self.assertEqual(reverse["source_changes"][0]["change"], "narrowed")
        self.assertEqual(impact.exit_code(reverse, "high", False), 0)

    def test_nested_objects_and_same_named_service(self):
        for s in (self.before, self.after):
            s["addrgrps"]["partners"] = {"member": ["LAN_HALVES"]}
            rule(s, 30)["srcaddr"] = ["partners"]
            s["servicegrps"]["web"] = {"member": ["HTTPS"]}
            rule(s, 30)["service"] = ["web"]
        self.after["addresses"]["LAN_HALF_A"]["subnet"] = "192.168.0.0 255.255.0.0"
        self.after["services"]["HTTPS"]["tcp-portrange"].append("8443")
        d = impact.analyze(self.before, self.after)
        self.assertIn(30, d["affected_policy_ids"])
        for key in ("source_changes", "service_changes"):
            item = next(r for r in d[key] if r["policyid"] == 30)
            self.assertEqual(item["change"], "widened")
            self.assertTrue(item["via_object"])
        self.assertIn("service widened", next(r["reasons"] for r in d["changed_exposures"] if r["policyid"] == 30))

    def test_blocked_management_is_not_an_exposure(self):
        self.after["local_in"] = []
        d = impact.analyze(self.before, self.after)
        self.assertEqual([r["kind"] for r in d["new_exposures"]], ["Management"])

    def test_missing_tables_are_not_removals_or_new_publications(self):
        self.after["unread"] = ["policy", "local_in"]
        self.after["policies"] = []
        self.after["local_in"] = []
        d = impact.analyze(self.before, self.after)
        self.assertFalse(d["new_exposures"])
        self.assertFalse(d["removed_exposures"])
        self.assertTrue(d["unverified_exposures"])
        self.assertFalse([x for x in d["changes"] if x["type"] == "Policy"])

    def test_lost_evidence_and_unsupported_policy(self):
        self.before["hits"] = {"32": {"hit_count": 12, "last_used": 1}}
        self.after["unread"] = ["zone"]
        rule(self.after, 30)["unsupported_match"] = ["ztna-status"]
        d = impact.analyze(self.before, self.after)
        self.assertFalse(d["score_comparable"])
        for reason in ("table zone", "hit counts for #32", "last-use dates for #32", "match checks for #30"):
            self.assertIn(reason, d["coverage_lost"])
        self.assertEqual(impact.exit_code(d, None, True), 3)
        self.assertEqual(impact.exit_code(d, None, False), 0)

    def test_unsupported_baseline_check_is_unverified(self):
        self.before["api_users"] = None
        d = impact.analyze(self.before, self.after)
        self.assertIn("APIUSER_NO_TRUSTHOST", {f["check"] for f in d["unverified_findings"]})
        self.assertEqual(impact.exit_code(d, "high", False), 0)

    def test_cli_coverage_gate_ignores_usage_findings(self):
        self.before["hits"] = {"30": {"hit_count": 0}}
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            base = Path(tmp) / "approved.json"
            base.write_text(json.dumps(self.before), encoding="utf-8")
            args = ["impact", str(base), str(SAMPLE), "--fail-on-new", "info"]
            self.assertEqual(cli.main(args), 0)
            self.assertEqual(cli.main(args + ["--fail-on-coverage-loss"]), 3)

    def test_different_scope_is_rejected(self):
        for field in ("vdom", "serial"):
            self.before["device"][field] = "A"
            self.after["device"][field] = "B"
            with self.assertRaisesRegex(ValueError, field):
                impact.analyze(self.before, self.after)
            self.after["device"][field] = "A"

    def test_terminal_html_and_json_do_not_include_events_or_commands(self):
        self.after["device"]["hostname"] = "<example>"
        self.after["change_log"] = [{"user": "SECRET_USER"}]
        rule(self.after, 30)["name"] = "<example>"
        d = impact.analyze(self.before, self.after)
        self.assertNotIn("<example>", impact_report.render_html(d))
        self.assertIn("&lt;example&gt;", impact_report.render_html(d))
        self.assertNotIn("SECRET_USER", json.dumps(d))
        self.assertNotIn('"cli":', json.dumps(d))

    def test_mixed_inputs_and_ci_writes_artifacts_before_failing(self):
        rule(self.before, 32)["status"] = "disable"
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            base, data, page = (Path(tmp) / name for name in ("base.json", "out.json", "out.html"))
            base.write_text(json.dumps(self.before), encoding="utf-8")
            args = ["impact", str(base), str(SAMPLE), "--html", str(page), "--json", str(data)]
            self.assertEqual(cli.main(args + ["--fail-on-new", "high"]), 2)
            result = json.loads(data.read_text(encoding="utf-8"))
            self.assertIn("TCP/3389", {r["service"] for r in result["new_exposures"]})
            self.assertIn("TCP/3389", page.read_text(encoding="utf-8"))
            self.assertEqual(cli.main(args), 0)
            with self.assertRaises(SystemExit):
                cli.main(args + ["--json", str(base)])
            self.assertEqual(json.loads(base.read_text(encoding="utf-8")), self.before)
            with self.assertRaises(SystemExit):
                cli.main(["impact", str(data), str(SAMPLE)])
