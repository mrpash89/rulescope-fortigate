"""Regression coverage for local, scoped audit exceptions."""
import contextlib
import copy
import csv
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rulescope import checks, cli, exceptions, model, report

SAMPLE = Path(__file__).with_name("sample.conf")
UUID = "11111111-0000-0000-0000-000000000032"


def policy(**changes):
    entry = {"device": {"hostname": "FGT-LAB"}, "vdom": "root", "check": "EXPOSED_RISKY",
             "policy_uuid": UUID, "owner": "Network team", "reason": "Migration", "expires": "2030-02-28"}
    entry.update(changes)
    return entry


def obj(check, kind, name, **changes):
    entry = policy(check=check, object={"type": kind, "name": name}, **changes)
    del entry["policy_uuid"]
    return entry


def document(*items):
    return {"version": 1, "exceptions": list(items)}


def registry(*items):
    return exceptions.Registry(document(*items))


def matched(result):
    return [f for f in result["findings"] if f.get("exception")]


class AuditExceptions(unittest.TestCase):
    def setUp(self):
        clock = patch("rulescope.exceptions._today", return_value="2030-02-27")
        self.addCleanup(clock.stop)
        self.today = clock.start()
        self.snap = model.from_config(SAMPLE.read_text(encoding="utf-8"))
        self.p = next(p for p in self.snap["policies"] if p["policyid"] == 32)

    def audit(self, *entries):
        return checks.analyze(self.snap, exception_registry=registry(*entries))

    def test_evidence_and_comparison_do_not_change(self):
        plain = checks.analyze(self.snap)
        result = checks.analyze(self.snap, baseline=plain, exception_registry=registry(policy()))
        for field in ("score", "grade", "severity_counts", "confidence", "practices", "exposure"):
            self.assertEqual(plain[field], result[field])
        self.assertEqual(result["comparison"]["resolved"], [])
        self.assertEqual(result["comparison"]["new"], [])
        self.assertEqual(len(matched(result)), 1)
        self.assertTrue(exceptions.active(matched(result)[0]))
        self.assertEqual(result["exceptions"]["open"], len(result["findings"]) - 1)
        self.assertEqual(result["exceptions"]["open_by_severity"]["high"], plain["severity_counts"]["high"] - 1)
        self.assertFalse(any(a["check"] == "EXPOSED_RISKY" for a in result["top_actions"]))
        self.assertNotIn("exceptions", self.snap)
        self.assertFalse(matched(checks.analyze(self.snap, baseline=result)))

    def test_expiry_boundary_reopens_saved_evidence(self):
        self.snap["collected_at"] = "2024-01-01T00:00:00+00:00"
        approvals = registry(obj("WEAK_CRYPTO", "setting", "system global"))
        for day, state in (("2030-02-27", "active"), ("2030-02-28", "expired"), ("2030-03-01", "expired")):
            self.today.return_value = day
            result = checks.analyze(self.snap, exception_registry=approvals)
            self.assertEqual(result["exceptions"][state], 1)
            self.assertEqual(matched(result)[0]["exception"]["status"], state)
            self.assertEqual("set strong-crypto enable" in report.remediation_cli(result), state == "expired")
            self.assertEqual(result["exceptions"]["as_of"], day)
            if state == "expired":
                self.assertIn("Expired / open", report.html_report(result, self.snap))
                self.assertIn("EXPIRED WEAK_CRYPTO", report.console_summary(result))

    def test_policy_uuid_follows_renumbering_not_reuse(self):
        self.p["policyid"] = 987
        self.assertEqual(matched(self.audit(policy()))[0]["policyid"], 987)
        self.p["policyid"] = 32
        for value in ("", None, "22222222-0000-0000-0000-000000000032"):
            self.p["uuid"] = value
            self.assertEqual(self.audit(policy())["exceptions"]["unmatched"], 1)
        self.p["uuid"] = UUID
        self.snap["policies"][0]["uuid"] = UUID
        self.assertFalse(matched(self.audit(policy())))

    def test_ambiguous_policy_number_cannot_borrow_an_approval(self):
        other = copy.deepcopy(self.p)
        other["uuid"] = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        self.snap["policies"].append(other)
        self.assertFalse(matched(self.audit(policy(policy_uuid=other["uuid"]))))

    def test_documented_example_and_html_priority(self):
        path = SAMPLE.parents[1] / "examples" / "audit-exceptions.json"
        approvals = exceptions.Registry.load(path)
        result = checks.analyze(self.snap, exception_registry=approvals)
        self.assertEqual(result["exceptions"]["active"], 1)
        self.assertEqual(result["exceptions"]["expired"], 1)
        page = report.html_report(result, self.snap)
        self.assertIn("1 active, 1 expired", page)
        self.assertNotIn("#check-EXPOSED_RISKY", page.split("Fix first</div>", 1)[1].split("</ul>", 1)[0])
        self.assertIn("EXPOSED_RISKY", page.split('id="exceptions"', 1)[1].split("</section>", 1)[0])

    def test_scope_check_and_device_identity(self):
        for entry in (policy(vdom="guest"), policy(device={"hostname": "other"}), policy(check="NO_NAME")):
            self.assertFalse(matched(self.audit(entry)))
        self.snap["device"]["serial"] = "LAB-01"
        self.assertFalse(matched(self.audit(policy())))
        self.assertEqual(len(matched(self.audit(policy(device={"serial": "LAB-01"})))), 1)
        self.snap["device"]["serial"] = "LAB-02"
        self.assertFalse(matched(self.audit(policy(device={"serial": "LAB-01"}))))

    def test_object_types_separate_identical_names(self):
        for table in ("addresses", "services"):
            self.snap[table]["same"] = dict(next(iter(self.snap[table].values())), name="same")
        self.snap["references"]["same"] = 0
        result = self.audit(obj("UNUSED_OBJECT", "firewall address", "same"))
        items = [f for f in result["findings"] if f["check"] == "UNUSED_OBJECT" and f["object"] == "same"]
        self.assertEqual({f["object_type"]: exceptions.active(f) for f in items},
                         {"firewall address": True, "firewall service custom": False})

    def test_disabled_policy_removed_from_cleanup_and_scripts(self):
        plain = checks.analyze(self.snap)
        result = self.audit(policy(check="DISABLED", policy_uuid=UUID[:-2] + "41"))
        self.assertEqual(result["cleanup"]["policies"], plain["cleanup"]["policies"] - 1)
        self.assertIn("delete 41", report.remediation_cli(plain))
        self.assertNotIn("delete 41", report.remediation_cli(result))

    def test_duplicate_remediation_from_another_check_is_withheld(self):
        result = self.audit(obj("ADMIN_TELNET", "system interface", "internal"))
        command = matched(result)[0]["cli"][2]
        self.assertTrue(any(f["check"] == "ADMIN_HTTP" and command in f["cli"] for f in result["findings"]))
        self.assertNotIn(command, report.remediation_cli(result))

    def test_output_safety_and_original_detail(self):
        result = self.audit(policy(owner="=1+1", reason="@test <example>"))
        f = matched(result)[0]
        self.assertIn(f["detail"], report.console_summary(result))
        page = report.html_report(result, self.snap)
        self.assertIn("@test &lt;example&gt;", page)
        self.assertNotIn("<example>", page)
        self.assertIn('id="exceptions"', page)
        rows = csv.DictReader(io.StringIO(report.findings_csv(result).lstrip("\ufeff")))
        row = next(r for r in rows if r["status"] == "active")
        self.assertEqual((row["owner"], row["notes"]), ("'=1+1", "'@test <example>"))
        self.assertEqual((row["policy_uuid"], row["expires"]), (UUID, "2030-02-28"))
        self.assertEqual(row["detail"], f["detail"])

    def test_invalid_and_duplicate_entries_reject_whole_file(self):
        for change in ({"policy_uuid": "32"}, {"policy_uuid": "00000000-0000-0000-0000-000000000000"},
                       {"policyid": 32}, {"vdom": "*"}, {"owner": " "}, {"reason": "x\ny"}, {"expires": "2030-02-29"},
                       {"expires": "20300228"}, {"check": "TYPO"}, {"check": "ADMIN_HTTP"}, {"owner": None},
                       {"device": {}}, {"device": {"hostname": "a", "serial": "b"}}, {"object": {"name": "any"}}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                registry(policy(**change))
        for key in policy():
            entry = policy()
            del entry[key]
            with self.assertRaises(ValueError):
                registry(entry)
        with self.assertRaises(ValueError):
            registry(policy(), policy(reason="Overlapping approval"))
        with self.assertRaises(ValueError):
            registry(obj("ADMIN_HTTP", "system admin", "admin"))
        for value in (None, [], {}, {"version": True, "exceptions": []}, {"version": 2, "exceptions": []}):
            with self.assertRaises(ValueError):
                exceptions.Registry(value)


class ExceptionCLI(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "approvals.json"
        self.report = self.root / "report.json"
        self.snapshot = self.root / "saved.json"
        self.snap = model.from_config(SAMPLE.read_text(encoding="utf-8"))
        self.snapshot.write_text(json.dumps(self.snap), encoding="utf-8")

    def run_cli(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as stream:
            code = cli.main([str(a) for a in args])
            return code, stream.getvalue()

    def write(self, *entries):
        self.source.write_text(json.dumps(document(*entries)), encoding="utf-8")

    def test_gate_only_excludes_active_and_rejects_embedded_approvals(self):
        # Keep one high finding in this synthetic config.
        config = self.root / "one.conf"
        config.write_text("config system global\n set hostname FGT-LAB\nend\nconfig system interface\n"
                          " edit port1\n  set role lan\n  set allowaccess telnet\n next\nend\n", encoding="utf-8")
        args = ("audit", "--config", config, "--fail-on", "high", "--json", self.report)
        self.assertEqual(self.run_cli(*args)[0], 2)
        for expires, expected in (("9999-01-01", 0), ("2000-01-01", 2)):
            self.write(obj("ADMIN_TELNET", "system interface", "port1", expires=expires))
            code, output = self.run_cli(*args, "--exceptions", self.source)
            self.assertEqual(code, expected)
            self.assertIn("ADMIN_TELNET", output)
            self.assertEqual(json.loads(self.report.read_text(encoding="utf-8"))["severity_counts"]["high"], 1)
        self.snap["exceptions"] = document(policy(expires="9999-01-01"))
        self.snapshot.write_text(json.dumps(self.snap), encoding="utf-8")
        self.assertEqual(self.run_cli("analyze", self.snapshot, "--fail-on", "high", "--json", self.report)[0], 2)
        self.assertNotIn("exceptions", json.loads(self.report.read_text(encoding="utf-8")))

    def test_bad_file_fails_before_collection_or_output(self):
        args = ("audit", "--config", SAMPLE, "--exceptions", self.source, "--json", self.report)
        with patch("rulescope.source.take_snapshot") as take:
            with self.assertRaises(SystemExit):
                self.run_cli(*args)
            for text in ("{", '{"version":1,"version":1,"exceptions":[]}'):
                self.source.write_text(text, encoding="utf-8")
                with self.assertRaises(SystemExit):
                    self.run_cli(*args)
            self.write(policy())
            with self.assertRaises(SystemExit):
                self.run_cli(*args, "--json", self.source)
            take.assert_not_called()
        self.assertFalse(self.report.exists())

    def test_redaction_matches_original_without_exposing_approval_text(self):
        self.write(policy(owner="PRIVATE_OWNER", reason="PRIVATE_REASON", expires="9999-01-01"),
                   obj("UNUSED_OBJECT", "firewall addrgrp", "Unused_Group", expires="9999-01-01"))
        args = ("analyze", self.snapshot, "--exceptions", self.source, "--redact", "--json", self.report)
        code, output = self.run_cli(*args)
        self.assertEqual(code, 0)
        data = self.report.read_text(encoding="utf-8")
        self.assertEqual(json.loads(data)["exceptions"]["active"], 2)
        for private in ("PRIVATE_OWNER", "PRIVATE_REASON", "FGT-LAB", "Unused_Group"):
            self.assertNotIn(private, data + output)

    def test_fleet_isolates_devices_and_does_not_store_decisions_in_snapshots(self):
        other = self.root / "other.conf"
        other.write_text(SAMPLE.read_text(encoding="utf-8").replace("FGT-LAB", "OTHER"), encoding="utf-8")
        inventory = self.root / "devices.ini"
        inventory.write_text(f"[one]\nconfig = {SAMPLE.resolve()}\n[two]\nconfig = {other}\n", encoding="utf-8")
        out, history = self.root / "out", self.root / "history"
        self.write(policy(owner="PRIVATE_OWNER", expires="9999-01-01"))
        code, _ = self.run_cli("fleet", "--inventory", inventory, "--exceptions", self.source,
                               "--out", out, "--snapshots", history)
        self.assertEqual(code, 0)
        summary = json.loads((out / "fleet.json").read_text(encoding="utf-8"))
        self.assertEqual([r["exceptions"]["active"] for r in summary["devices"]], [1, 0])
        self.assertIn("report.html#exceptions", (out / "index.html").read_text(encoding="utf-8"))
        self.assertNotIn("PRIVATE_OWNER", json.dumps(summary))
        for path in history.rglob("*.json"):
            self.assertNotIn("PRIVATE_OWNER", path.read_text(encoding="utf-8"))
