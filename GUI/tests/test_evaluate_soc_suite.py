import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from subprocess import run
from sys import executable

from tools import evaluate_soc_suite as soc


class ArchivedSuiteTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.manifest = {"schema_version": soc.VERSION, "revision": "test", "criteria_version": "test_review",
                         "as_of": "2026-01-01T01:00:00Z", "cases": []}

    def fixture(self, case_number, verdicts, *, report_mutation=None, repeats=False, support=False):
        ident = format(case_number, "032x")
        revision = "a" * 64
        steps, actual, traces, events = [], [], [], []
        case = {"label": f"case-{case_number}", "execution_id": ident, "scenario_id": ident,
                "plan_sha256": revision, "behaviors": []}
        self.manifest["cases"].append(case)
        for i, verdict in enumerate(verdicts, 1):
            tech = ["T1057"]
            if repeats and i > 1:
                case["behaviors"][0]["steps"].append(i)
            else:
                case["behaviors"].append({"techniques": tech, "steps": [i]})
            rule = "92032" if verdict == soc.DETECTED else "67027"
            ref = {"index": "wazuh-alerts-fixture", "document_id": f"doc-{case_number}-{i}", "rule_id": rule}
            steps.append({"index": i, "role": "setup" if support and i == 2 else "test",
                          "techniques": tech, "behavior_status": "corroborated"})
            actual.append({"index": i, "state": "completed", "exit_code": 0,
                           "collected_at": "2026-01-01T00:00:01Z", "finished_at": "2026-01-01T00:00:04Z"})
            traces.append({"index": i, "status": verdict, "reason": "fixture_reason", "evidence": [ref],
                           "criterion": {"id": "criterion", "version": "test_review", "detection_rule_ids": ["92032"]}})
            events.append({**ref, "agent": {"id": "001"}, "rule": {"id": rule}, "timestamp": "2026-01-01T00:00:03Z",
                           "correlation": {"ambiguous": False, "explicit_conflict": False, "step_index": i}})
        proofs = []
        for i in range(1, len(verdicts) + 1):
            observation = {"execution_id": ident, "step_index": i, "observed": True,
                           "source_kind": "endpoint_observation", "event_time": "2026-01-01T00:00:02Z"}
            raw = json.dumps(observation).encode()
            fingerprint = hashlib.sha256(raw).hexdigest()
            path = self.root / 'ground_truth' / (fingerprint + '.json')
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(raw)
            proofs.append({"index": i, "status": "corroborated", "independent": True,
                           "source_kind": "endpoint_observation", "evidence_refs": [{"sha256": fingerprint}],
                           "event_time": "2026-01-01T00:00:02Z"})
        journal = {"id": ident, "scenario_job_id": ident, "plan_sha256": revision, "steps": actual}
        report = {"execution_id": ident, "evidence": events,
                  "behavior_verification": {"steps": proofs},
                  "collection": {"identity_policy": {"verified": True}, "status": "complete",
                                 "identity_attestation": {"agent": {"id": "001"}},
                                 "ingest_pending": False, "truncated": False, "mode": "alerts_and_archives",
                                 "window": {"end": "2026-01-01T00:00:05Z", "ingest_deadline": "2026-01-01T00:01:05Z"}},
                  "behavior_tracking": {"rows": steps, "evaluation": {"criteria_version": "test_review", "rows": traces}}}
        if report_mutation:
            report_mutation(report)
        for folder, file, data in (("executions", "execution_result.json", journal),
                                   ("telemetry_reports", "report.json", report)):
            path = self.root / folder / ident / file
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps(data), encoding="utf-8")
        return ident

    def test_four_outcomes_and_missing_journal_remain_in_denominator(self):
        self.fixture(1, [soc.DETECTED])
        self.fixture(2, [soc.DETECTED, soc.ABSENT])
        self.fixture(3, [soc.ABSENT])
        last = self.fixture(4, [soc.DETECTED])
        (self.root / "executions" / last / "execution_result.json").unlink()
        output = soc.evaluate(self.root, self.manifest, "fixture")
        self.assertEqual(output["distribution"], dict.fromkeys(soc.CLASSES, 1))
        self.assertEqual(output["fully_detected_all"], soc.fraction(1, 4))
        self.assertEqual(output["fully_detected_evaluable"], soc.fraction(1, 3))
        self.assertEqual(output["cases"][-1]["reason"], "journal_missing")

    def test_support_and_repeated_steps_are_not_extra_objectives(self):
        self.fixture(1, [soc.DETECTED, soc.ABSENT], repeats=True, support=True)
        case = soc.evaluate(self.root, self.manifest, "fixture")["cases"][0]
        self.assertEqual(case["behavior_count"], 1)
        self.assertEqual(case["outcome"], "fully_detected")

    def test_duplicate_documents_are_deduplicated(self):
        self.fixture(1, [soc.DETECTED], report_mutation=lambda r: r["evidence"].extend(r["evidence"][:]))
        evidence = soc.evaluate(self.root, self.manifest, "fixture")["evidence"][0]["steps"][0]["evidence"]
        self.assertEqual(len(evidence), 1)

    def test_generic_rule_and_tag_do_not_replace_semantic_evidence(self):
        def generic(report):
            report["evidence"][0]["rule"] = {"id": "92057", "mitre_ids": ["T1057"]}
            trace = report["behavior_tracking"]["evaluation"]["rows"][0]
            trace["criterion"]["detection_rule_ids"] = ["92057"]
            trace["evidence"][0]["rule_id"] = "92057"

        self.fixture(1, [soc.DETECTED], report_mutation=generic)
        outcome = soc.evaluate(self.root, self.manifest, "fixture")["evidence"][0]
        self.assertEqual(outcome["outcome"], soc.UNKNOWN)
        self.assertEqual(outcome["steps"][0]["reason"], "matching_evidence_not_verified")

    def test_alerts_only_cannot_establish_negative(self):
        self.fixture(1, [soc.ABSENT], report_mutation=lambda r: r["collection"].update(mode="alerts_only"))
        output = soc.evaluate(self.root, self.manifest, "fixture")
        self.assertEqual(output["fully_detected_evaluable"], soc.fraction(0, 0))
        self.assertEqual(output["evidence"][0]["steps"][0]["reason"], "negative_observability_not_verified")

    def test_unverified_behavior_preserves_historical_verdict(self):
        self.fixture(1, [soc.DETECTED], report_mutation=lambda r: r["behavior_tracking"]["rows"][0].update(behavior_status="unknown"))
        row = soc.evaluate(self.root, self.manifest, "fixture")["evidence"][0]["steps"][0]
        self.assertEqual(row["historical_verdict"], soc.DETECTED)
        self.assertEqual(row["soc_verdict"], soc.UNKNOWN)

    def test_cli_is_reproducible_and_refuses_historical_output(self):
        self.fixture(1, [soc.DETECTED])
        manifest = self.root / "manifest.json"
        manifest.write_text(json.dumps(self.manifest), encoding="utf-8")
        cmd = [executable, "-B", soc.__file__, "--root", str(self.root), "--manifest", str(manifest), "--output"]
        for name in ("out1", "out2"):
            run([*cmd, str(self.root / name)], check=True, capture_output=True)
        for filename in ("evaluation.json", "evaluation.md"):
            self.assertEqual((self.root / "out1" / filename).read_bytes(), (self.root / "out2" / filename).read_bytes())
        refused = run([*cmd, str(self.root / "executions" / "invalid")], capture_output=True)
        self.assertNotEqual(refused.returncode, 0)
        bad = copy.deepcopy(self.manifest)
        bad["cases"][0]["behaviors"][0]["steps"] = [1, 1]
        with self.assertRaises(ValueError):
            soc.evaluate(self.root, bad, "fixture")
