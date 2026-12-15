"""Offline regression tests for audit accuracy and change tracking."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from rulescope import checks, cli, diff, model, report, usage
from rulescope.redact import redact


POLICY = """config firewall policy
    edit 7
        set name "demo"
        set srcintf "lan"
        set dstintf "dmz"
        set action accept
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "HTTPS"
        set logtraffic all
    next
end
"""

MULTI = """config global
    config system global
        set hostname "sample"
    end
    config system interface
        edit "portA"
            set vdom "A"
            set role wan
        next
        edit "portB"
            set vdom "B"
            set role wan
            set allowaccess https
        next
    end
end
config vdom
    edit "A"
    next
    edit "B"
    next
end
"""


def policy_snapshot():
    snap = model.from_config(POLICY)
    snap["collected_at"] = "2026-11-01T00:00:00+00:00"
    return snap


def practice(result, key):
    return next(p for p in result["practices"]["items"] if p["id"] == key)


def local_snapshot(*actions):
    """None indicates an unavailable table. No actions means a successful empty read."""
    rules = [{"policyid": {"accept": 1, "deny": 2}[action], "intf": "wan1",
              "srcaddr": "all", "dstaddr": "all", "service": "ALL",
              "action": action, "status": "enable", "schedule": "always"}
             for action in actions if action]
    return model.from_api({
        "policy": {"results": []},
        "interface": {"results": [{"name": "wan1", "role": "wan", "allowaccess": "https"}]},
        "local_in": None if actions == (None,) else {"results": rules},
    })


class ReviewTests(unittest.TestCase):
    def test_empty_backup_fails_ci(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "empty.conf"
            path.write_text("", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                try:
                    rc = cli.main(["audit", "--config", str(path), "--advisories", "off", "--fail-on", "high"])
                except SystemExit as exc:
                    rc = exc.code
            self.assertTrue(rc, "An empty backup returned success")

    def check_incomplete_import(self, data):
        snap = policy_snapshot()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "export.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            try:
                usage.apply(snap, usage.load(str(path)), path.name, usage.to_epoch("2026-01-01"))
            except ValueError:
                return  # Explicit rejection is acceptable.
        result = checks.analyze(snap)
        script = report.remediation_cli(result)
        self.assertNotRegex(script, r"(?m)^[ \t]*set status disable\s*$")
        self.assertFalse(any(f["check"] == "UNUSED" for f in result["findings"]))

    def test_error_response_is_not_usage(self):
        self.check_incomplete_import({"status": "error", "http_status": 403})

    def test_truncated_aggregation_cannot_prove_zero(self):
        self.check_incomplete_import({"aggregations": {"by_policy": {
            "sum_other_doc_count": 7, "buckets": [{"key": 8, "doc_count": 50}]}}})

    def test_comparison_only_uses_shared_policy_evidence(self):
        old, new = policy_snapshot(), policy_snapshot()
        for snap in (old, new):
            snap["policies"].append(dict(snap["policies"][0], policyid=8, srcintf=["other"]))
        usage.apply(old, usage._from_csv("policyid,hits\n7,0\n8,0"), "before.csv")
        usage.apply(new, usage._from_csv("policyid,hits\n7,1"), "after.csv")
        progress = checks.analyze(new, baseline=old)["comparison"]
        self.assertEqual([f["policyid"] for f in progress["resolved"] if f["check"] == "UNUSED"], [7])

    def test_missing_usage_is_not_a_resolution(self):
        old = policy_snapshot()
        usage.apply(old, {"7": {"hit_count": 0, "last_used": 0}}, "counts.csv")
        self.assertIn("UNUSED", {f["check"] for f in checks.analyze(old)["findings"]})
        comparison = checks.analyze(policy_snapshot(), baseline=old)["comparison"]
        self.assertNotIn("UNUSED", {f["check"] for f in comparison["resolved"]})

    def test_unknown_hits_do_not_pass_bp20(self):
        snap = policy_snapshot()
        snap["policies"][0]["logtraffic"] = "utm"
        usage.apply(snap, {"8": {"hit_count": 5, "last_used": 0}}, "counts.csv")
        self.assertNotEqual(practice(checks.analyze(snap), "BP20")["status"], "pass")

    def test_allow_before_deny_is_not_fully_blocked(self):
        result = checks.analyze(local_snapshot("accept", "deny"))
        self.assertNotEqual(practice(result, "BP04")["status"], "pass")
        self.assertFalse(result["exposure"][0]["source"].startswith("blocked"))

    def test_local_in_reorder_is_a_change(self):
        d = diff.diff_snapshots(local_snapshot("deny", "accept"), local_snapshot("accept", "deny"))
        self.assertFalse(d["empty"])
        self.assertTrue(any("moved" in a for a in d["alerts"]))
        self.assertIn("local-in policy", diff.render_text(d).lower())
        self.assertIn("Moved", diff.render_html(d))

    def test_unreadable_local_in_is_not_a_removal(self):
        d = diff.diff_snapshots(local_snapshot("deny"), local_snapshot(None))
        self.assertFalse(any(o["change"] == "removed" for o in d["objects"]), d["alerts"])
        self.assertIn("Local-in policy", d["uncompared"])
        self.assertFalse(diff.diff_snapshots(local_snapshot(None), local_snapshot("deny"))["objects"])

    def test_selected_vdom_excludes_other_wan(self):
        result = checks.analyze(model.from_config(MULTI, vdom="A"))
        self.assertEqual(result["wan_interfaces"], ["portA"])
        self.assertFalse(any(row["external"].startswith("portB:") for row in result["exposure"]))

    def test_direct_reference_overrides_stale_metadata(self):
        snap = model.from_api({
            "policy": {"results": [{"policyid": 7, "srcaddr": [{"name": "Finance"}]}]},
            "address": {"results": [{"name": "Finance", "q_ref": 0}]},
        })
        self.assertFalse(checks.check_objects(snap))

    def test_reference_counts_are_scoped_to_object_type(self):
        snap = model.from_api({
            "policy": {"results": [{"policyid": 7, "srcaddr": [{"name": "Finance"}],
                                    "dstaddr": [{"name": "all"}], "service": [{"name": "ALL"}]}]},
            "address": {"results": [{"name": "Finance", "q_ref": 1}]},
            "service_custom": {"results": [{"name": "Finance", "q_ref": 0}]},
        })
        found = [f["detail"] for f in checks.analyze(snap)["findings"] if f["check"] == "UNUSED_OBJECT"]
        self.assertFalse(any("firewall address" in detail for detail in found), found)
        self.assertEqual(found, ['firewall service custom "Finance" is not referenced.'])
        private, mapping = redact(snap)
        self.assertNotIn("Finance", json.dumps(private["references_by_table"]))
        unused = [f["object"] for f in checks.analyze(private)["findings"] if f["check"] == "UNUSED_OBJECT"]
        self.assertEqual(unused, [mapping["services"]["Finance"]])

    def test_malformed_or_incomplete_counts(self):
        for data in ({}, {"timed_out": True, "results": []}, {"_shards": {"failed": 1}, "results": []},
                     [{"policyid": 7}], [{"policyid": 7, "hit_count": -1}],
                     [{"policyid": 7, "hit_count": 0.5}], {"results": None}):
            with self.subTest(data=data), self.assertRaises(ValueError):
                usage._from_json(data)
        for row in ("7,", "7", "7.9,0"):
            with self.subTest(row=row), self.assertRaises(ValueError):
                usage._from_csv("policyid,hits\n" + row)
        snap = model.from_api({"policy_stats": {"results": [{"policyid": 7}]}})
        self.assertNotIn("7", snap["hits"])

    def test_legacy_zeros_are_unknown_and_explicit_zeros_still_work(self):
        snap = policy_snapshot()
        usage.apply(snap, usage._from_csv("policyid,hits\n7,0"), "counts.csv")
        self.assertEqual(checks.analyze(snap)["stats"]["zero_hit"], 1)
        del snap["explicit_usage"]
        self.assertFalse(checks.analyze(snap)["usage_count_ids"])

    def test_missing_timestamp_does_not_prove_recent_use(self):
        snap = policy_snapshot()
        usage.apply(snap, usage._from_csv("policyid,hits\n7,5"), "counts.csv")
        self.assertEqual(practice(checks.analyze(snap), "BP20")["status"], "unknown")
        snap["hits"]["7"]["last_used"] = model.iso_epoch(snap["collected_at"]) - 3600
        self.assertEqual(practice(checks.analyze(snap), "BP20")["status"], "pass")

    def test_unrecognized_and_unclosed_backups(self):
        for text in ("unrelated data", "# metadata only", "config system global\nset hostname demo"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                model.from_config(text)
        self.assertEqual(model.from_config("config firewall policy\nend")["policies"], [])

    def test_api_and_saved_snapshot_interfaces_are_scoped(self):
        rows = [{"name": "portA", "vdom": "A", "role": "wan"},
                {"name": "portB", "vdom": "B", "role": "wan", "allowaccess": "http"}]
        snap = model.from_api({"interface": {"results": rows}}, vdom="A")
        self.assertEqual(list(snap["interfaces"]), ["portA"])
        snap["interfaces"]["portB"] = model._interface("portB", rows[1])
        self.assertEqual(checks.analyze(snap)["wan_interfaces"], ["portA"])

    def test_partial_api_table_is_not_a_deletion_or_resolution(self):
        old = local_snapshot("deny")
        new = model.from_api({"interface": {"results": [], "limit_reached": True}})
        self.assertIn("interface", new["unread"])
        self.assertFalse(any(o["type"] == "Interface" for o in diff.diff_snapshots(old, new)["objects"]))
        progress = checks.analyze(new, baseline=old)["comparison"]
        self.assertNotIn("ADMIN_WAN", {f["check"] for f in progress["resolved"]})
        with self.assertRaises(ValueError):
            model.from_api({"policy": {"results": [], "limit_reached": True}})

    def test_unknown_and_ambiguous_legacy_references(self):
        snap = model.from_api({"address": {"results": [{"name": "demo", "q_ref": None}]}})
        self.assertFalse(checks.check_objects(snap))
        snap["services"]["demo"] = model._service("demo", {})
        del snap["references_by_table"]
        snap["references"] = {"demo": 0}
        self.assertFalse(checks.check_objects(model.upgrade(snap)))

    def test_disabled_or_unrelated_accept_does_not_override_deny(self):
        for fields in ({"status": "disable"}, {"intf": ["unrelated"]}):
            snap = local_snapshot("accept", "deny")
            snap["local_in"][0].update(fields)
            self.assertEqual(practice(checks.analyze(snap), "BP04")["status"], "pass")


class PositiveControls(unittest.TestCase):
    def test_deny_first_blocks(self):
        result = checks.analyze(local_snapshot("deny", "accept"))
        self.assertTrue(result["exposure"][0]["source"].startswith("blocked"))

    def test_successful_empty_table_confirms_removal(self):
        d = diff.diff_snapshots(local_snapshot("deny"), local_snapshot())
        self.assertTrue(any(o["change"] == "removed" for o in d["objects"]))

    def test_owning_vdom_includes_wan(self):
        result = checks.analyze(model.from_config(MULTI, vdom="B"))
        self.assertTrue(any(row["external"].startswith("portB:") for row in result["exposure"]))


if __name__ == "__main__":
    unittest.main()
