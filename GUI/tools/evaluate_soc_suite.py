"""Aggregate saved SOC evidence without contacting services or changing history."""

import argparse
import hashlib
import json
import re
from collections import Counter
from datetime import datetime
from pathlib import Path
from statistics import median

VERSION = "soc_suite_v1"
UNKNOWN = "not_evaluable"
ABSENT = "no_detection_observed"
DETECTED = "detected"
CLASSES = ("fully_detected", "partially_detected", ABSENT, UNKNOWN)
ID = re.compile(r"[0-9a-f]{32}")
SHA = re.compile(r"[0-9a-f]{64}")
TECH = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
LABEL = re.compile(r"[A-Za-z0-9_.:-]{1,96}")
GENERIC_RULES = {"67027", "91816", "92057"}


def read(path):
    if path.is_symlink() or any(p.is_symlink() for p in path.parents):
        raise ValueError("Artifact paths must be regular, non-symbolic paths")
    data = path.read_bytes()
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object")
    return value, hashlib.sha256(data).hexdigest()


def token(value):
    return value if isinstance(value, str) and LABEL.fullmatch(value) else None


def indexed(rows):
    result = {}
    for row in rows:
        key = row.get("index")
        if type(key) is not int or key in result:
            raise ValueError("Invalid or duplicate step index")
        result[key] = row
    return result


def instant(value):
    try:
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return when if when.tzinfo is not None else None
    except (ValueError, AttributeError):
        return None


def case_outcome(outcomes):
    if not outcomes or UNKNOWN in outcomes:
        return UNKNOWN
    if all(value == DETECTED for value in outcomes):
        return "fully_detected"
    if all(value == ABSENT for value in outcomes):
        return ABSENT
    return "partially_detected"


def fraction(count, total):
    return {"numerator": count, "denominator": total, "value": count / total if total else None}


def independent_proof(root, run, index, proof):
    """Resolve content-addressed independent observations, never trust a status flag alone."""
    refs = proof.get("evidence_refs") or []
    if not isinstance(refs, list) or not refs:
        return False
    for ref in refs:
        fingerprint = ref.get("sha256") if isinstance(ref, dict) else None
        if not isinstance(fingerprint, str) or not SHA.fullmatch(fingerprint):
            return False
        try:
            observation, actual_hash = read(root / "ground_truth" / (fingerprint + ".json"))
        except (OSError, ValueError):
            return False
        if (actual_hash != fingerprint or observation.get("execution_id") != run
                or observation.get("step_index") != index or observation.get("observed") is not True
                or observation.get("source_kind") != proof.get("source_kind")
                or instant(observation.get("event_time")) != instant(proof.get("event_time"))):
            return False
    return True


def validated_manifest(manifest):
    if manifest.get("schema_version") != VERSION or not token(manifest.get("revision")):
        raise ValueError("Unsupported manifest schema or revision")
    if not token(manifest.get("criteria_version")) or not instant(manifest.get("as_of")):
        raise ValueError("Manifest needs a criteria version and timezone-aware cutoff")
    cases = manifest["cases"]
    if not isinstance(cases, list):
        raise ValueError("Manifest cases must be a list")
    seen = set()
    for case in cases:
        run = case["execution_id"]
        scenario = case["scenario_id"]
        if not ID.fullmatch(run) or not ID.fullmatch(scenario) or not SHA.fullmatch(case["plan_sha256"]):
            raise ValueError("Invalid execution, scenario or plan fingerprint")
        if run in seen or not token(case["label"]):
            raise ValueError("Duplicate execution or invalid label")
        seen.add(run)
        indexes = set()
        for group in case["behaviors"]:
            if group.get("aggregation", "all") not in ("all", "any"):
                raise ValueError("Behavior aggregation must be all or any")
            steps = group["steps"]
            techniques = group["techniques"]
            if (not steps or any(type(i) is not int or i < 1 for i in steps)
                    or len(set(steps)) != len(steps) or indexes.intersection(steps)
                    or len(techniques) != 1 or not TECH.fullmatch(techniques[0])):
                raise ValueError("Invalid or overlapping behavior group")
            indexes.update(steps)
    return cases


def assess_step(index, actual, step, trace, report, criterion_version, cutoff, ambiguous_documents=()):
    collection = report.get("collection") or {}
    refs = []
    verdict = trace.get("status")
    criterion = trace.get("criterion") or {}
    if verdict not in (DETECTED, ABSENT):
        return UNKNOWN, token(trace.get("reason")) or "no_reviewed_criteria", refs
    if criterion.get("version") != criterion_version or not token(criterion.get("id")):
        return UNKNOWN, "criterion_version_mismatch", refs
    if step.get("behavior_status") != "corroborated":
        return UNKNOWN, "behavior_not_independently_verified", refs
    proof = next((p for p in (report.get("behavior_verification") or {}).get("steps", [])
                  if p.get("index") == index), {})
    if (proof.get("status") != "corroborated" or proof.get("independent") is not True
            or proof.get("source_kind") not in ("endpoint_observation", "receiver_receipt", "browser_observation")
            or not proof.get("evidence_refs") or not instant(proof.get("event_time"))):
        return UNKNOWN, "independent_proof_missing", refs
    if (collection.get("identity_policy") or {}).get("verified") is not True:
        return UNKNOWN, "identity_unverified", refs
    expected_agent = (collection.get("identity_attestation") or {}).get("agent") or {}
    if not token(expected_agent.get("id")):
        return UNKNOWN, "identity_unverified", refs

    start = instant(actual.get("collected_at"))
    end = instant(actual.get("finished_at"))
    window = collection.get("window") or collection.get("event_window") or {}
    close = instant(window.get("end"))
    occurrence = instant(proof.get("event_time"))
    if not start or not end or not close or not start <= occurrence <= end <= close <= cutoff:
        return UNKNOWN, "window_not_verified", refs
    wanted = {(r.get("index"), r.get("document_id"), str(r.get("rule_id") or "")) for r in trace.get("evidence") or []}
    seen = set()
    for event in report.get("evidence") or []:
        rule = str((event.get("rule") or {}).get("id") or "")
        key = (event.get("index"), event.get("document_id"), rule)
        corr = event.get("correlation") or {}
        when = instant(event.get("timestamp") or event.get("event_time"))
        if (key not in wanted or key in seen or not token(key[0]) or not token(key[1])
                or key[:2] in ambiguous_documents
                or (event.get("agent") or {}).get("id") != expected_agent["id"]
                or event.get("test_marker") or corr.get("step_index") != index
                or corr.get("ambiguous") is not False or corr.get("explicit_conflict") is not False
                or (event.get("source") or {}).get("component") in ("execution", "scenario", "survey")
                or not when or not start <= when <= close):
            continue
        if verdict == DETECTED and (not key[0].startswith("wazuh-alerts-") or rule in GENERIC_RULES
                                   or rule not in {str(x) for x in criterion.get("detection_rule_ids", [])}):
            continue
        seen.add(key)
        source = event.get("source") or {}
        refs.append({"index": key[0], "document_id": key[1], "rule_id": token(rule),
                     "source": token(source.get("channel")) or token(source.get("component")),
                     "timestamp": when.isoformat()})
    if not refs:
        return UNKNOWN, "matching_evidence_not_verified", refs
    if verdict == ABSENT:
        deadline = instant(window.get("ingest_deadline"))
        if (collection.get("status") != "complete" or collection.get("mode") != "alerts_and_archives"
                or collection.get("truncated") is not False or collection.get("ingest_pending") is not False
                or collection.get("error") or not deadline or not close <= deadline <= cutoff):
            return UNKNOWN, "negative_observability_not_verified", refs
    return verdict, token(trace.get("reason")), refs


def evaluate(root, manifest, manifest_sha):
    cases = validated_manifest(manifest)
    cutoff = instant(manifest["as_of"])
    registry = manifest["criteria_version"]
    details, summary, latencies = [], [], []
    coverage = {k: set() for k in ("planned", "executed", "evaluated", "detected")}
    # Reject conflicting assignments symmetrically, independent of case ordering.
    owners = {}
    for case in cases:
        try:
            report, _ = read(root / "telemetry_reports" / case["execution_id"] / "report.json")
            for event in report.get("evidence", []):
                corr = event.get("correlation") or {}
                key = (event.get("index"), event.get("document_id"))
                if token(key[0]) and token(key[1]) and type(corr.get("step_index")) is int:
                    owners.setdefault(key, set()).add((case["execution_id"], corr["step_index"]))
        except (OSError, ValueError, AttributeError, TypeError):
            continue
    ambiguous_documents = {key for key, assignments in owners.items() if len(assignments) > 1}
    for case in cases:
        run = case["execution_id"]
        source = {}
        metadata_error = None
        started = False
        try:
            journal, source["journal_sha256"] = read(root / "executions" / run / "execution_result.json")
            started = (journal.get("id") == run and journal.get("scenario_job_id") == case["scenario_id"]
                       and journal.get("plan_sha256") == case["plan_sha256"]
                       and any(instant(s.get("collected_at")) for s in journal.get("steps", [])))
            report, source["report_sha256"] = read(root / "telemetry_reports" / run / "report.json")
            if (journal.get("id") != run or report.get("execution_id") != run
                    or journal.get("scenario_job_id") != case["scenario_id"]
                    or journal.get("plan_sha256") != case["plan_sha256"]):
                raise ValueError("Artifact identity mismatch")
            if (report.get("collection") or {}).get("fixture") is True:
                raise ValueError("Fixture found in historical source")
            tracking = report.get("behavior_tracking") or {}
            evaluation = tracking.get("evaluation") or {}
            actual = indexed(journal.get("steps") or [])
            steps = indexed(tracking.get("rows") or [])
            traces = indexed(evaluation.get("rows") or [])
            verified = indexed((report.get("behavior_verification") or {}).get("steps") or [])
        except FileNotFoundError:
            metadata_error = "journal_missing" if "journal_sha256" not in source else "report_missing"
        except (OSError, TypeError, ValueError, AttributeError):
            metadata_error = "artifact_invalid_or_mismatched"

        outcomes = []
        for group in case["behaviors"]:
            technique = set(group["techniques"])
            coverage["planned"].update(technique)
            rows = []
            for idx in group["steps"]:
                step = steps.get(idx, {}) if not metadata_error else {}
                trace = traces.get(idx, {}) if not metadata_error else {}
                jstep = actual.get(idx, {}) if not metadata_error else {}
                proof = verified.get(idx, {}) if not metadata_error else {}
                performed = jstep.get("state") == "completed" and str(jstep.get("exit_code")) == "0"
                if performed and technique == set(step.get("techniques") or []):
                    coverage["executed"].update(technique)
                if metadata_error:
                    verdict, reason, refs = UNKNOWN, metadata_error, []
                elif not step or technique != set(step.get("techniques") or []):
                    verdict, reason, refs = UNKNOWN, "technique_mapping_unverified", []
                elif step.get("role") not in ("test", "unclassified"):
                    verdict, reason, refs = UNKNOWN, "support_step_excluded", []
                elif evaluation.get("criteria_version") != registry:
                    verdict, reason, refs = UNKNOWN, "criteria_registry_unverified", []
                elif step.get("role") == "unclassified":
                    verdict, reason, refs = UNKNOWN, "behavior_role_unreviewed", []
                elif not independent_proof(root, run, idx, proof):
                    verdict, reason, refs = UNKNOWN, "independent_proof_missing", []
                else:
                    verdict, reason, refs = assess_step(idx, jstep, step, trace, report, registry, cutoff, ambiguous_documents)
                proof = verified.get(idx, {}) if not metadata_error else {}
                occurrence = instant(proof.get("event_time"))
                if verdict == DETECTED and proof.get("status") == "corroborated" and occurrence:
                    first_alert = min(instant(ref["timestamp"]) for ref in refs)
                    if first_alert >= occurrence:
                        latencies.append((first_alert - occurrence).total_seconds())
                collection = report.get("collection", {}) if not metadata_error else {}
                window = collection.get("window") or collection.get("event_window") or {}
                deadline = instant(window.get("ingest_deadline"))
                telemetry_status = "unknown"
                related = [e for e in report.get("evidence", [])
                           if (e.get("correlation") or {}).get("step_index") == idx
                           and (e.get("correlation") or {}).get("ambiguous") is False
                           and (e.get("correlation") or {}).get("explicit_conflict") is False
                           and not e.get("test_marker")] if not metadata_error else []
                if refs:
                    telemetry_status = "observed"
                elif (not related and not metadata_error and collection.get("status") == "complete"
                      and collection.get("mode") == "alerts_and_archives"
                      and collection.get("truncated") is False and collection.get("ingest_pending") is False
                      and not collection.get("error") and deadline and deadline <= cutoff
                      and (collection.get("identity_policy") or {}).get("verified") is True):
                    telemetry_status = "not_observed_in_checked_sources"
                rows.append({"step": idx, "execution_status": token(jstep.get("state")),
                             "telemetry_status": telemetry_status,
                             "ground_truth": {"status": token(proof.get("status")),
                                              "source_kind": token(proof.get("source_kind")),
                                              "evidence_sha256": [r["sha256"] for r in proof.get("evidence_refs", [])
                                                                  if isinstance(r, dict) and SHA.fullmatch(str(r.get("sha256", "")))],
                                              "event_time": occurrence.isoformat() if occurrence else None},
                             "behavior_status": token(step.get("behavior_status")), "soc_verdict": verdict,
                             "historical_verdict": token(trace.get("status")),
                             "historical_reason": token(trace.get("reason")),
                             "criterion_id": token((trace.get("criterion") or {}).get("id")),
                             "criteria_version": token((trace.get("criterion") or {}).get("version")),
                             "evidence": refs, "reason": reason})
            # Repeated steps count as one behavioral objective. A valid positive
            # establishes its detection. A negative requires every repetition.
            values = {row["soc_verdict"] for row in rows if row["reason"] != "support_step_excluded"}
            outcome = (DETECTED if values == {DETECTED} or (group.get("aggregation") == "any" and DETECTED in values)
                       else ABSENT if values == {ABSENT} else UNKNOWN)
            outcomes.append(outcome)
            if outcome != UNKNOWN:
                coverage["evaluated"].update(technique)
            if outcome == DETECTED:
                coverage["detected"].update(technique)
            details.append({"case": case["label"], "execution_id": run, "techniques": sorted(technique),
                            "outcome": outcome, "steps": rows})
        counts = Counter(outcomes)
        summary.append({"case": case["label"], "execution_id": run, "scenario_id": case["scenario_id"], "source": source,
                        "execution_started": bool(started),
                        "behavior_count": len(outcomes), "detected": counts[DETECTED],
                        ABSENT: counts[ABSENT], UNKNOWN: counts[UNKNOWN],
                        "reason": metadata_error or ("no_main_objectives" if not outcomes else
                                                     "main_objective_unresolved" if UNKNOWN in outcomes else "all_objectives_evaluated"),
                        "outcome": case_outcome(outcomes)})

    counts = Counter(row["outcome"] for row in summary)
    latencies.sort()
    n = len(latencies)
    archived_reports = [path for path in (root / "telemetry_reports").glob("*/report.json")
                        if ID.fullmatch(path.parent.name) and not path.is_symlink() and not path.parent.is_symlink()]
    unmatched = sum(not (root / "executions" / p.parent.name / "execution_result.json").is_file() for p in archived_reports)
    return {"schema_version": VERSION, "manifest_revision": manifest["revision"], "manifest_sha256": manifest_sha,
            "criteria_version": registry, "as_of": manifest["as_of"], "distribution": {k: counts[k] for k in CLASSES},
            "archive_inventory": {"report_files": len(archived_reports), "report_files_without_journal": unmatched},
            "fully_detected_all": fraction(counts["fully_detected"], len(cases)),
            "fully_detected_evaluable": fraction(counts["fully_detected"], len(cases) - counts[UNKNOWN]),
            "coverage": {k: sorted(v) for k, v in coverage.items()},
            "latency": {"samples": n, "mean_seconds": sum(latencies) / n if n else None,
                        "definition": "first_matched_alert_timestamp_minus_verified_behavior_time",
                        "percentile_method": "nearest_rank", "median_seconds": median(latencies) if n else None,
                        "p95_seconds": latencies[(95 * n + 99) // 100 - 1] if n else None},
            "cases": summary, "evidence": details}


def markdown(data):
    dist = data["distribution"]
    total = data["fully_detected_all"]
    eligible = data["fully_detected_evaluable"]
    names = dict(zip(CLASSES, ("Phát hiện đầy đủ", "Phát hiện một phần", "Không quan sát thấy phát hiện", "Chưa đủ dữ liệu")))
    lines = ["# Đánh giá SOC từ hiện vật lịch sử", "",
             f'Bộ ca: {data["manifest_revision"]} · Tiêu chí: {data["criteria_version"]}',
             f'Đầy đủ / toàn bộ: {total["numerator"]}/{total["denominator"]}' if total["denominator"] else "Bộ ca rỗng.",
             f'Đầy đủ / ca đủ điều kiện: {eligible["numerator"]}/{eligible["denominator"]}' if eligible["denominator"] else "Tỷ lệ trên tập đủ điều kiện: chưa xác định vì mẫu số rỗng.",
             "", *(f"- {names[k]}: {dist[k]}" for k in CLASSES), "",
             f'Báo cáo ngoài bộ ca được kiểm kê theo file: {data["archive_inventory"]["report_files_without_journal"]}'
             f'/{data["archive_inventory"]["report_files"]} file báo cáo thiếu journal tương ứng.',
             "",
             "Verdict lịch sử nằm trong cột đối chiếu. Kết luận mới yêu cầu xác minh hành vi độc lập.",
             "", "| Ca | Execution ID | Hành vi chính | Phát hiện | Không thấy | Chưa đủ | Kết luận | Lý do |",
             "|---|---|---:|---:|---:|---:|---|---|"]
    for row in data["cases"]:
        lines.append(f'| {row["case"]} | {row["execution_id"]} | {row["behavior_count"]} | {row["detected"]} | {row[ABSENT]} | {row[UNKNOWN]} | {names[row["outcome"]]} | {row["reason"]} |')
    lines.extend(["", "## Độ phủ", "", *(f"- {k}: {len(v)} · {', '.join(v) or '—'}" for k, v in data["coverage"].items()),
                  f'- Cặp mốc tính độ trễ: {data["latency"]["samples"]}',
                  "", "## Bảng bằng chứng", "",
                  "| Ca | ATT&CK | Bước | Lệnh | Hành vi | Verdict lịch sử | Verdict đối chiếu | Tiêu chí | Lý do | Tham chiếu |",
                  "|---|---|---:|---|---|---|---|---|---|---|"])
    for group in data["evidence"]:
        for row in group["steps"]:
            refs = " · ".join(f'{r["index"]}/{r["document_id"]} (rule {r["rule_id"] or "—"}, {r["source"] or "—"})'
                              for r in row["evidence"])
            lines.append(f'| {group["case"]} | {", ".join(group["techniques"])} | {row["step"]} | '
                         f'{row["execution_status"] or "—"} | {row["behavior_status"] or "—"} | '
                         f'{row["historical_verdict"] or "—"} | {row["soc_verdict"]} | '
                         f'{row["criterion_id"] or "—"} / {row["criteria_version"] or "—"} | '
                         f'{row["reason"] or "—"} | {refs or "—"} |')
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="New directory outside historical storage")
    args = parser.parse_args()
    root = args.root.absolute()
    output = args.output.absolute()
    protected = ("outputs", "scenario_outputs", "executions", "telemetry_reports", "scenario_library", "scenario_packages", "audit")
    if (output.is_symlink() or any(p.is_symlink() for p in output.parents)
            or any(output.resolve().is_relative_to((root / p).resolve()) for p in protected)):
        parser.error("Output must be outside historical storage and symbolic paths")
    manifest, fingerprint = read(args.manifest.absolute())
    data = evaluate(root, manifest, fingerprint)
    output.mkdir(exist_ok=False)
    (output / "evaluation.json").write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (output / "evaluation.md").write_text(markdown(data), encoding="utf-8")
    print(json.dumps({"output": str(output), "distribution": data["distribution"], "fully_detected_all": data["fully_detected_all"]}))


if __name__ == "__main__":
    main()
