"""Read-only campaign reports. No network, execution, configuration or history writes."""
import hashlib
import html
import io
import json
import threading
import struct
import zlib
from collections import Counter
from pathlib import Path
from xml.sax.saxutils import escape
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from tools import evaluate_soc_suite as suite

VERSION = "soc_assessment_20261206"
_SNAPSHOTS = {}
_SNAPSHOT_LOCK = threading.RLock()
LABELS = dict(zip(suite.CLASSES, (
    "Phát hiện đầy đủ", "Phát hiện một phần", "Không quan sát thấy phát hiện", "Cần đối chiếu bổ sung")))
BEHAVIOR_LABELS = {
    "detected": "Phát hiện hành vi", "telemetry_only": "Đã ghi nhận hoạt động, cần cải thiện cảnh báo",
    "no_telemetry": "Cần kiểm tra đường thu thập", "execution_failed": "Cần xử lý bước kiểm thử",
    "inconclusive": "Cần đối chiếu bổ sung",
}
REASONS = {
    "journal_missing": "Bổ sung nhật ký thực thi đúng phiên và kiểm tra hash kế hoạch.",
    "report_missing": "Bổ sung báo cáo thu thập của phiên đã thực thi.",
    "artifact_invalid_or_mismatched": "Đối chiếu định danh và tính toàn vẹn của artifact.",
    "behavior_not_independently_verified": "Thu bằng chứng xác minh hành vi độc lập với alert Wazuh.",
    "independent_proof_missing": "Gắn bằng chứng quan sát độc lập, nguồn và thời điểm hành vi.",
    "behavior_role_unreviewed": "Rà soát vai trò hành vi chính, chuẩn bị hoặc dọn dẹp.",
    "negative_observability_not_verified": "Kiểm tra nguồn dữ liệu, phân trang và thời gian chờ ingest.",
    "identity_unverified": "Đối chiếu host và agent của phiên lịch sử.",
    "window_not_verified": "Đối chiếu thời gian hành vi, cửa sổ thu thập và đồng hồ.",
    "matching_evidence_not_verified": "Rà soát ngữ cảnh alert và tham chiếu tài liệu tương ứng.",
    "no_reviewed_criteria": "Rà soát tiêu chí phát hiện theo hành vi và nguồn log.",
    "technique_mapping_unverified": "Đối chiếu hành vi thực tế với mapping ATT&CK.",
    "criteria_registry_unverified": "Ghim phiên bản bộ tiêu chí khớp báo cáo.",
    "criterion_version_mismatch": "Đối chiếu phiên bản tiêu chí của hành vi.",
}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                     separators=(",", ":")).encode()).hexdigest()


def remember(data):
    """Pin a displayed report for matching exports; bound in-memory retention."""
    with _SNAPSHOT_LOCK:
        _SNAPSHOTS[data['snapshot_id']] = json.dumps(data, ensure_ascii=False)
        while len(_SNAPSHOTS) > 16:
            del _SNAPSHOTS[next(iter(_SNAPSHOTS))]
    return data


def recalled(identifier):
    with _SNAPSHOT_LOCK:
        return json.loads(_SNAPSHOTS[identifier])


_LIVE = {}


def signature(root):
    """Cheap change marker over every saved journal and report; moves whenever a run adds data."""
    root = Path(root)
    digest_ = hashlib.sha256()
    for sub, name in (('executions', 'execution_result.json'), ('telemetry_reports', 'report.json')):
        for path in sorted((root / sub).glob('*/' + name)):
            try:
                stat = path.stat()
            except OSError:
                continue
            digest_.update(f'{path.parent.name}:{stat.st_mtime_ns}:{stat.st_size};'.encode())
    try:   # a refreshed rule inventory changes how every saved alert is judged
        stat = (root / 'review' / 'rule_inventory.json').stat()
        digest_.update(f'inventory:{stat.st_mtime_ns}:{stat.st_size};'.encode())
    except OSError:
        pass
    return digest_.hexdigest()[:16]


def live(root, manifest_path=None):
    """Current snapshot, rebuilt only when the saved runs changed."""
    sig = signature(root)
    key = str(root)
    with _SNAPSHOT_LOCK:
        hit = _LIVE.get(key)
        if hit and hit[0] == sig:
            return hit[1]
    data = snapshot(root, manifest_path)
    data['version'] = sig
    remember(data)
    with _SNAPSHOT_LOCK:
        _LIVE[key] = (sig, data)
    return data


def snapshot(root, manifest_path=None):
    """Build immutable-by-value snapshot from an explicitly pinned historical suite."""
    root = Path(root)
    try:
        manifest, fingerprint = suite.read(Path(manifest_path or root / "tools/soc_suite_manifest.json"))
    except OSError:
        from .soc_dashboard import run_inventory
        from .soc_model import portfolio
        result = {"schema_version": VERSION, "portfolio": portfolio(root), "run_inventory": run_inventory(root, [])}
        result["snapshot_id"] = digest(result)
        return result
    data = suite.evaluate(root, manifest, fingerprint)
    attempted = [c for c in data["cases"] if c["execution_started"]]
    dist = Counter(c["outcome"] for c in attempted)
    total = len(attempted)
    eligible = total - dist[suite.UNKNOWN]
    behaviors = []
    recommendations = {}
    for group in data["evidence"]:
        for step in group["steps"]:
            if step["reason"] == "support_step_excluded":
                continue
            status = "inconclusive"
            if step["soc_verdict"] == suite.DETECTED:
                status = "detected"
            elif step["soc_verdict"] == suite.ABSENT:
                status = "telemetry_only"
            elif step["execution_status"] in ("failed", "error") and step["ground_truth"]["status"] != "corroborated":
                status = "execution_failed"
            elif step.get("telemetry_status") == "not_observed_in_checked_sources":
                status = "no_telemetry"
            row = {**step, "execution_id": group["execution_id"], "case": group["case"],
                   "techniques": group["techniques"], "assessment_status": status}
            behaviors.append(row)
            if status != "detected":
                reason = step["reason"] or "no_reviewed_criteria"
                action = ("Rà soát rule và decoder cho telemetry đã đối chiếu, sau đó thử lại cùng tiêu chí."
                          if status == "telemetry_only" else REASONS.get(reason, "Rà soát tiêu chí và bằng chứng của hành vi."))
                item = recommendations.setdefault(reason, {"reason": reason, "action": action, "cases": []})
                ref = {"execution_id": group["execution_id"], "step": step["step"]}
                if ref not in item["cases"]:
                    item["cases"].append(ref)
    objective_counts = Counter(g["outcome"] for g in data["evidence"])
    coverage = []
    for technique in data["coverage"]["planned"]:
        groups = [g for g in data["evidence"] if technique in g["techniques"]]
        coverage.append({"technique": technique, "planned": len(groups),
                         "eligible": sum(g["outcome"] != suite.UNKNOWN for g in groups),
                         "detected": sum(g["outcome"] == suite.DETECTED for g in groups)})
    result = {
        "schema_version": VERSION, "manifest_revision": data["manifest_revision"],
        "manifest_sha256": fingerprint, "criteria_version": data["criteria_version"],
        "as_of": data["as_of"], "scope": "Đánh giá hồi cứu cấu hình SOC trong bộ phiên được ghim.",
        "selection": manifest.get("selection", ""),
        "notes": "Mapping ATT&CK lịch sử cần được rà soát trước khi khái quát độ phủ. Mỗi kỹ thuật chỉ chứng minh các biến thể đã thử.",
        "attempted": total, "listed": len(data["cases"]),
        "start_unconfirmed": len(data["cases"]) - total,
        "unique_scenarios": len({c["scenario_id"] for c in attempted}),
        "distribution": {k: dist[k] for k in suite.CLASSES},
        "fully_detected_all": suite.fraction(dist["fully_detected"], total),
        "fully_detected_evaluable": suite.fraction(dist["fully_detected"], eligible),
        "assessment_completeness": suite.fraction(eligible, total),
        "behavior_detection": suite.fraction(objective_counts[suite.DETECTED],
                                             objective_counts[suite.DETECTED] + objective_counts[suite.ABSENT]),
        "technique_detection": suite.fraction(len(data["coverage"]["detected"]), len(data["coverage"]["evaluated"])),
        "latency": data["latency"], "coverage": coverage, "cases": data["cases"],
        "behaviors": behaviors, "recommendations": sorted(recommendations.values(), key=lambda r: (-len(r["cases"]), r["reason"])),
        "baseline_metrics": {"status": "not_applicable", "reason": "Cần baseline lành tính có nhãn và đơn vị đánh giá thống nhất."},
        "archive_inventory": data["archive_inventory"],
    }
    from .soc_dashboard import run_inventory
    from .soc_model import portfolio
    result['portfolio'] = portfolio(root)
    result['run_inventory'] = run_inventory(root, data['cases'])
    result["snapshot_id"] = digest(result)
    return result


def ratio(value):
    n, d = value["numerator"], value["denominator"]
    return f"{n}/{d} ({100 * n / d:.1f}%)" if d else "Không áp dụng · mẫu số rỗng"


CASE_NAMES = {'EP01': 'Kiểm kê máy Windows', 'EP02': 'Thao tác với tệp tin',
              'EP03': 'Hoạt động mạng', 'WEB01': 'Kiểm thử ứng dụng web',
              'WEB02': 'Kiểm thử đăng nhập', 'DISC': 'Thu thập thông tin máy'}


def case_name(row):
    return CASE_NAMES.get(row['case'], row['case'])


def user_answers(data):
    """Answer the design's six user questions without inventing measurement results."""
    total = data['attempted']
    eligible = data['fully_detected_evaluable']['denominator']
    full = data['distribution']['fully_detected']
    partial = data['distribution']['partially_detected']
    pending = data['distribution'][suite.UNKNOWN]
    if not eligible:
        conclusion = 'Chưa thể kết luận SOC phát hiện tốt hay kém.'
        explanation = (f'Đã ghi nhận {total} lượt kiểm thử. Các kết quả đang cần xác minh hành vi thực tế '
                       'hoặc đối chiếu cảnh báo trước khi chấm khả năng phát hiện.' if total else
                       'Cần có lượt kiểm thử được xác nhận đã chạy để bắt đầu đánh giá.')
    else:
        conclusion = f'SOC phát hiện đầy đủ {full}/{eligible} lượt đã xác minh kết quả.'
        explanation = (f'Trong tổng số {total} lượt đã chạy, {partial} lượt được phát hiện một phần '
                       f'và {pending} lượt cần xác minh thêm. Kết quả chỉ áp dụng cho bộ thử này.')
    detected = [case_name(r) for r in data['cases'] if r['outcome'] == 'fully_detected']
    missed = [case_name(r) for r in data['cases'] if r['outcome'] in ('partially_detected', suite.ABSENT)]
    latency = data['latency']
    return [
        ('SOC có phát hiện tấn công không?', conclusion + ' ' + explanation),
        ('Đã kiểm tra những gì?', f'{data["unique_scenarios"]} kịch bản, {total} lượt đã chạy. '
         + ('Đã xác nhận phát hiện đầy đủ: ' + ', '.join(detected) + '.' if detected else
            'Xem từng loại kiểm thử và kết quả trong bảng bên dưới.')),
        ('SOC bỏ sót ở đâu?', 'Các kịch bản có hành vi không được cảnh báo: ' + ', '.join(missed) + '.' if missed else
         'Hiện chưa có trường hợp đủ bằng chứng để kết luận SOC bỏ sót. Cảnh báo ít hoặc kết quả đang chờ xác minh không tự chứng minh bỏ sót.'),
        ('SOC phát hiện có nhanh không?',
         f'Thời gian phát hiện trung vị là {latency["median_seconds"]} giây, từ {latency["samples"]} lần đo. '
         'Đây là thời gian từ hành vi đã xác minh đến cảnh báo phù hợp đầu tiên.' if latency['samples'] else
         'Chưa có cặp thời điểm hành vi và cảnh báo phù hợp để đo. Cần ghi nhận hai thời điểm này trong lượt kiểm thử tiếp theo.'),
        ('Có thể tin kết quả đến đâu?',
         f'{eligible}/{total} lượt đã đủ căn cứ để kết luận phát hiện. Mỗi kết luận phải chỉ ra hành vi thực sự xảy ra và cảnh báo liên quan. '
         'Độ chính xác của cảnh báo còn cần thử thêm các hoạt động bình thường.'),
        ('Nên cải thiện điều gì trước?',
         'Trước tiên hoàn thiện việc xác minh kết quả kiểm thử. Sau đó mới xác định đúng phần thu thập hoặc cảnh báo cần sửa.' if pending or not total else
         'Ưu tiên các hành vi đã xác minh xảy ra nhưng chưa có cảnh báo phù hợp. Kiểm tra lại cùng kịch bản sau khi cải thiện.'),
    ]


def plain_action(reason):
    if reason in ('criteria_registry_unverified', 'criterion_version_mismatch', 'no_reviewed_criteria'):
        return 'Xác định cảnh báo nào thực sự chứng minh từng hành vi tấn công, rồi đối chiếu lại kết quả.'
    if reason == 'behavior_role_unreviewed':
        return 'Chỉ rõ bước nào là hành vi cần SOC phát hiện, bước nào chỉ chuẩn bị hoặc dọn dẹp.'
    if reason in ('independent_proof_missing', 'behavior_not_independently_verified'):
        return 'Bổ sung bằng chứng từ máy được kiểm thử để xác nhận hành vi thực sự đã xảy ra.'
    return REASONS.get(reason, 'Kiểm tra lại bằng chứng của các lượt liên quan trước khi kết luận.')


def case_explanation(data, row):
    if row['outcome'] != suite.UNKNOWN:
        return f'Đã xác nhận cảnh báo đúng {row["detected"]}/{row["behavior_count"]} hành vi chính.'
    reasons = dict.fromkeys(b['reason'] for b in data['behaviors'] if b['execution_id'] == row['execution_id'])
    actions = list(dict.fromkeys(plain_action(reason) for reason in reasons))
    prefix = f'Đã xác nhận {row["detected"]} hành vi được cảnh báo. ' if row['detected'] else ''
    return prefix + ' '.join(actions or ['Cần kiểm tra nhật ký và bằng chứng của lượt thử.'])


def sections(data):
    """Single report projection shared by HTML and Word, including evidence drilldown."""
    latency = data["latency"]
    return [
        ("1. SOC đang phát hiện đến đâu?", [q + ' ' + a for q, a in user_answers(data)],
         [(["Kết quả kiểm thử", "Số lượt"], [[LABELS[k], str(v)] for k, v in data["distribution"].items()])]),
        ("2. Đã kiểm tra những loại tấn công nào?", [
            'Các loại kiểm thử: ' + ', '.join(dict.fromkeys(case_name(r) for r in data['cases'])) + '.',
            f'Bộ thử dự kiến kiểm tra {len(data["coverage"])} mã kỹ thuật ATT&CK. Đây là danh mục kỹ thuật dùng để mô tả hành vi tấn công.',
            'Một kỹ thuật được phát hiện trong bộ thử chỉ chứng minh trường hợp đã thử, không đại diện cho mọi cách tấn công cùng loại.'
         ],
         [(["ATT&CK", "Mục tiêu dự kiến", "Đủ điều kiện", "Phát hiện"],
           [[r["technique"], str(r["planned"]), str(r["eligible"]), str(r["detected"])] for r in data["coverage"]])]),
        ("3. Kết quả từng kịch bản có ý nghĩa gì?", [
            'Phát hiện đầy đủ nghĩa là SOC cảnh báo đúng tất cả hành vi chính. Phát hiện một phần nghĩa là có hành vi được cảnh báo và có hành vi bị bỏ sót.',
            'Cần đối chiếu bổ sung nghĩa là phải kiểm tra thêm bằng chứng trước khi kết luận; trạng thái này không được tính là SOC bỏ sót.'
         ],
         [(["Nội dung kiểm thử", "Kết quả", "Giải thích"],
           [[case_name(r), LABELS[r["outcome"]],
             case_explanation(data, r)]
            for r in data["cases"]])]),
        ("4. Vì sao có kết luận này?", ["Mở bằng chứng để kiểm tra hành vi, thời điểm và cảnh báo mà hệ thống dùng để đưa ra kết luận.",
                              "Snapshot: " + data["snapshot_id"], "Tiêu chí: " + data["criteria_version"]],
         [(["Lượt / bước / ATT&CK", "Kết quả", "Hành vi / alert", "Tham chiếu"],
           [[r["execution_id"] + f' / {r["step"]} / ' + ", ".join(r["techniques"]), BEHAVIOR_LABELS[r["assessment_status"]],
             str(r["ground_truth"].get("event_time") or "Cần mốc hành vi") + " → " + ", ".join(e["timestamp"] for e in r["evidence"]),
             "; ".join(e["index"] + "/" + e["document_id"] + " · rule " + str(e["rule_id"]) for e in r["evidence"]) or r["reason"] or "Cần đối chiếu"]
            for r in data["behaviors"]])]),
        ("5. Cần làm gì để cải thiện?", [
            'Các việc dưới đây giúp xác định đúng vấn đề trước khi sửa hệ thống SOC. Số lượng là số bước bị ảnh hưởng, không phải số tấn công bị bỏ sót.'
         ],
         [(["Việc cần làm", "Áp dụng cho", "Khi nào hoàn tất?"],
           [[plain_action(r['reason']), str(len(r["cases"])) + ' bước: ' + ', '.join(dict.fromkeys(
               case_name(c) for c in data['cases'] if c['execution_id'] in {ref['execution_id'] for ref in r['cases']})),
             'Mỗi bước giải thích được hành vi đã xảy ra và cảnh báo có phát hiện đúng hành vi đó hay không.'] for r in data["recommendations"]])]),
    ]


def render_html(data, page='overview', query=None):
    """One screen of the aggregate dashboard, rendered from the pinned snapshot."""
    from .soc_views import render_page
    return render_page(data, page, query)


def portfolio_sections(data, query=None):
    """Word sections for the aggregate of every run with step-level evidence; None without a portfolio."""
    from .soc_model import TIERS, TIER_LABELS, model, parse_window
    from .soc_views import day
    if 'portfolio' not in data:
        return None
    m = model(data, parse_window(query))
    t = m['totals']
    o = m['overall']
    kpis = [['Lần chạy được đánh giá', f'{t["runs"]} (trong {t["all_runs"]} lần chạy đã lưu)'], ['Bước kiểm thử', str(t['steps'])],
            ['Kỹ thuật ATT&CK đã thử', f'{t["techniques"]} (trong {t["tactics"]} giai đoạn)'],
            ['Cảnh báo SOC ghi nhận', f'{t["alerts"]} (từ {t["rules"]} rule)'],
            ['SOC ghi nhận (bước có cảnh báo)', f'{t["seen_pct"]}% ({t["seen"]}/{t["steps"]})'],
            ['Có cảnh báo gắn ATT&CK', f'{t["mapped_pct"]}% ({t["mapped"]}/{t["steps"]})'],
            ['Khớp kỹ thuật', f'{t["matched_pct"]}% ({t["matched"]}/{t["steps"]})']]
    overall_rows = ([['Xếp hạng toàn hệ thống', f'{o["grade"]} ({o["score"]}/100)']] +
                    [[f'{pl["label"]} (trọng số {round(pl["weight"] * 100)}%)', f'{pl["value"]:.0f}% → {pl["points"]:.1f} điểm'] for pl in o['pillars']] +
                    [['Ghi chú', ' '.join(o['notes'] + o['todo']) or '—']]) if o else []
    tier_table = (['Mức phát hiện (theo thứ tự trên biểu đồ)', 'Số bước'],
                  [[TIER_LABELS[k], str(t['tiers'][k])] for k in ('det', 'spec', 'none', 'seen')])
    return [
        ('1. Tổng quan năng lực phát hiện', [f'Giai đoạn {day(t["first"])} – {day(t["last"])}. Mỗi bước kiểm thử được xếp vào mức cao nhất mà bằng chứng đạt được.',
                                               'Snapshot: ' + data['snapshot_id']], [(['Đánh giá toàn hệ thống', 'Kết quả'], overall_rows)] * bool(o) + [(['Chỉ số', 'Giá trị'], kpis), tier_table]),
        ('2. Phát hiện theo giai đoạn tấn công', ['Mỗi kỹ thuật được xếp vào một giai đoạn chính theo danh mục ATT&CK.'],
         [(['Giai đoạn', 'Kỹ thuật', 'Bước'] + [TIER_LABELS[k] for k in TIERS],
           [[f'{x["name"]} ({x["vn"]})', str(x['techniques']), str(x['steps'])] + [str(x['counts'][k]) for k in TIERS] for x in m['stages']] or [['—'] * 7])]),
        ('3. Bước không thấy cảnh báo', ['Các bước thực thi không có cảnh báo trong cửa sổ thời gian, hoặc bộ đánh giá kết luận không thấy phát hiện.'],
         [(['Kịch bản', 'Bước', 'Kỹ thuật', 'Ghi chú'],
           [[g['scenario'], str(g['step']), ', '.join(g['techniques']) or '—', g['why']] for g in m['missed'][:40]] or [['—'] * 4])]),
        ('4. Rule Wazuh được kích hoạt', ['Số cảnh báo duy nhất theo từng rule trong các lần chạy được đánh giá.'],
         [(['Rule', 'Mô tả', 'Cảnh báo'], [[r['id'], r.get('description') or '—', str(r['count'])] for r in m['rules'][:15]] or [['—'] * 3])]),
        ('5. Khuyến nghị cải thiện', ['Các việc dưới đây rút ra từ dữ liệu của các lần chạy đã tổng hợp.'],
         [(['Mức', 'Vấn đề', 'Số liệu', 'Khuyến nghị', 'Phạm vi'], [[r['level'], r['problem'], r['evidence'], r['action'], r['scope']] for r in m['recs']] or [['—'] * 5]),
          (['Mức', 'Kỹ thuật', 'Hiện trạng', 'Nguồn dữ liệu nên bật', 'Rule nên bổ sung'],
           [[r['level'], f'{r["technique"]} ({r["steps"]} bước)', TIER_LABELS[r['cat']], r['source'], r['idea']] for r in m['tech_recs']] or [['—'] * 5])]),
    ], [t['tiers']['det'], t['tiers']['spec'], t['tiers']['none'], t['tiers']['seen']]


def render_docx(data, query=None):
    """Portable Word export using OOXML only; no provider or external dependency."""
    def para(text, style=None):
        props = f'<w:pPr><w:pStyle w:val="{style}"/></w:pPr>' if style else ''
        return f'<w:p>{props}<w:r><w:t xml:space="preserve">{escape(str(text))}</w:t></w:r></w:p>'

    aggregate = portfolio_sections(data, query)
    body = [para('Đánh giá năng lực phát hiện SOC', 'Title')]
    for title, paragraphs, tables in (aggregate[0] if aggregate else sections(data)):
        body.append(para(title, 'Heading1'))
        body.extend(para(p) for p in paragraphs)
        if title.startswith('1.'):
            body.append('<w:p><w:r><w:drawing><wp:inline xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"><wp:extent cx="5486400" cy="1371600"/><wp:docPr id="1" name="Phân bố kết quả" descr="Bốn thanh theo thứ tự bảng kết quả, chiều dài biểu diễn số lượt"/><a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:nvPicPr><pic:cNvPr id="1" name="chart.png"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" r:embed="chart"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="5486400" cy="1371600"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>')
            body.append(para('Biểu đồ theo thứ tự: khớp kỹ thuật ATT&CK (xanh lá), có cảnh báo gắn ATT&CK (vàng), không thấy cảnh báo (đỏ), chỉ có cảnh báo chung (xám).' if aggregate else 'Biểu đồ: bốn nhóm theo thứ tự bảng dưới. Số liệu bằng 0 giữ thanh rỗng.'))
        for headings, rows in tables:
            width = 9360 // len(headings)
            body.append('<w:tbl><w:tblPr><w:tblW w:w="9360" w:type="dxa"/><w:tblBorders>' +
                        ''.join(f'<w:{side} w:val="single" w:sz="4" w:color="D8E1EB"/>' for side in ('top','left','bottom','right','insideH','insideV')) +
                        '</w:tblBorders></w:tblPr><w:tblGrid>' + f'<w:gridCol w:w="{width}"/>' * len(headings) + '</w:tblGrid>')
            for n, row in enumerate([headings, *rows]):
                body.append('<w:tr>' + ('<w:trPr><w:tblHeader/></w:trPr>' if n == 0 else ''))
                for value in row:
                    body.append(f'<w:tc><w:tcPr><w:tcW w:w="{width}" w:type="dxa"/><w:shd w:fill="' + ('DFEAF6' if n == 0 else 'FFFFFF') + '"/></w:tcPr>' + para(value) + '</w:tc>')
                body.append('</w:tr>')
            body.append('</w:tbl>')
    body.append('<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1134" w:right="1273" w:bottom="1134" w:left="1273"/></w:sectPr>')
    files = {
        '[Content_Types].xml': '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="png" ContentType="image/png"/><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/></Types>',
        '_rels/.rels': '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>',
        'word/_rels/document.xml.rels': '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="chart" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/chart.png"/><Relationship Id="styles" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>',
        'word/document.xml': '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>' + ''.join(body) + '</w:body></w:document>',
        'word/styles.xml': '<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri"/><w:sz w:val="22"/></w:rPr></w:rPrDefault></w:docDefaults><w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:rPr><w:b/><w:sz w:val="36"/><w:color w:val="173451"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:pPr><w:keepNext/><w:spacing w:before="240" w:after="120"/><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/><w:sz w:val="28"/><w:color w:val="173451"/></w:rPr></w:style></w:styles>',
    }
    output = io.BytesIO()
    with ZipFile(output, 'w', ZIP_DEFLATED) as z:
        for name, content in files.items():
            info = ZipInfo(name, (2026, 12, 6, 0, 0, 0))
            info.compress_type = ZIP_DEFLATED
            z.writestr(info, '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' + content)
        info = ZipInfo('word/media/chart.png', (2026, 12, 6, 0, 0, 0))
        info.compress_type = ZIP_DEFLATED
        z.writestr(info, chart_png(aggregate[1] if aggregate else list(data['distribution'].values())))
    return output.getvalue()


def chart_png(values):
    """Small deterministic PNG bar chart. The adjacent table provides labels/counts."""
    width, height = 800, 200
    colors = ((25, 135, 84), (224, 155, 32), (172, 62, 73), (90, 110, 137))
    maximum = max(1, sum(values))
    rows = bytearray()
    for y in range(height):
        rows.append(0)
        i = min(3, y // 50)
        length = int(760 * values[i] / maximum)
        for x in range(width):
            fill = 10 <= y % 50 < 40 and 20 <= x < 780
            color = colors[i] if fill and x < 20 + length else (233, 239, 246) if fill else (255, 255, 255)
            rows.extend(color)
    def chunk(kind, content):
        return struct.pack('!I', len(content)) + kind + content + struct.pack('!I', zlib.crc32(kind + content) & 0xffffffff)
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('!2I5B', width, height, 8, 2, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(bytes(rows))) + chunk(b'IEND', b''))
