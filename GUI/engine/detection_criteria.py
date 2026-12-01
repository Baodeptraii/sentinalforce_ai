"""Deterministic detection criteria registry and evaluation for fixture and real sessions."""
import hashlib
from pathlib import Path
from .execution_context import FIXED_SOURCES

VERSION = 'detection_evaluation_v2'
FIXTURE_VERSION = 'fixture_detection_criteria_v1'
REAL_VERSION = 'real_detection_criteria_v1'
OUTCOMES = ('detected', 'no_detection_observed', 'not_evaluable')


def _file_lifecycle_revision():
    path = Path(__file__).with_name('file_lifecycle.py')
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return ''


def _rev(ability_id):
    entry = FIXED_SOURCES.get(ability_id)
    return (entry[1],) if entry else ()


# Reviewed real-session criteria: keyed by canonical ability_id, bound to pinned
# source revision, required telemetry mode, and semantically relevant Wazuh rule IDs.
# Generic process-creation/wrapper alerts (67027, 92057, 91816) serve only as proof
# of Windows process/PowerShell telemetry ingestion, never as web/file/C2 detection.
REAL_CRITERIA = {
    # EP-01 Discovery
    'f8de05d1741dcc468f772ab0ff4dac72': {
        'id': 'real-ep01-tasklist-v1',
        'version': REAL_VERSION,
        'source_revisions': _rev('f8de05d1741dcc468f772ab0ff4dac72'),
        'telemetry_mode': 'process_or_script',
        'detection_rule_ids': ('100113', '92032', '92036'),
        'description': 'Liệt kê tiến trình (tasklist); yêu cầu rule phát hiện hành vi discovery.',
    },
    'a6bff7612c9f5dec9c44574181feac26': {
        'id': 'real-ep01-get-service-v1',
        'version': REAL_VERSION,
        'source_revisions': _rev('a6bff7612c9f5dec9c44574181feac26'),
        'telemetry_mode': 'process_or_script',
        'detection_rule_ids': ('100130', '92032', '92036'),
        'description': 'Liệt kê dịch vụ Windows qua PowerShell; tách riêng log wrapper với rule phát hiện.',
    },
    'dca8b042fcdffcc1f5cddcff4122c434': {
        'id': 'real-ep01-systeminfo-reg-v1',
        'version': REAL_VERSION,
        'source_revisions': _rev('dca8b042fcdffcc1f5cddcff4122c434'),
        'telemetry_mode': 'process_or_script',
        'detection_rule_ids': ('92032', '100113'),
        'description': 'Thu thập systeminfo và truy vấn registry qua cmd; đối chiếu rule Sysmon cmd/discovery.',
    },
    'feaced8f-f43f-452a-9500-a5219488abb8': {
        'id': 'real-ep01-useraccount-v1',
        'version': REAL_VERSION,
        'source_revisions': _rev('feaced8f-f43f-452a-9500-a5219488abb8'),
        'telemetry_mode': 'process_or_script',
        'detection_rule_ids': ('100113', '92036'),
        'description': 'Liệt kê tài khoản cục bộ (Win32_UserAccount); yêu cầu rule account enumeration.',
    },
    '670f7a429a198da72915103c264bded4': {
        'id': 'real-ep01-net-share-v1',
        'version': REAL_VERSION,
        'source_revisions': _rev('670f7a429a198da72915103c264bded4'),
        'telemetry_mode': 'process_or_script',
        'detection_rule_ids': ('92036', '100113'),
        'description': 'Liệt kê chia sẻ mạng qua net.exe; đối chiếu rule Sysmon net.exe / enumeration.',
    },
    'e06fb51c7690053f4bee3efd998a621b': {
        'id': 'real-ep01-network-config-v1',
        'version': REAL_VERSION,
        'source_revisions': _rev('e06fb51c7690053f4bee3efd998a621b'),
        'telemetry_mode': 'process_or_script',
        'detection_rule_ids': ('92036', '100122', '100113'),
        'description': 'Khảo sát cấu hình mạng (ipconfig/arp/netsh/net); đối chiếu rule network discovery.',
    },
    # EP-02 Ransom-style file simulation
    'ransom-append-000000000006': {
        'id': 'real-ep02-file-append-v1',
        'version': REAL_VERSION,
        'source_revisions': _rev('ransom-append-000000000006'),
        'telemetry_mode': 'file_event',
        'detection_rule_ids': ('100131', '550', '553', '554'),
        'description': 'Chỉnh sửa nội dung file lab; yêu cầu bằng chứng file/FIM và rule hành vi file.',
    },
    'ransom-rename-note-000000000007': {
        'id': 'real-ep02-file-rename-note-v1',
        'version': REAL_VERSION,
        'source_revisions': _rev('ransom-rename-note-000000000007'),
        'telemetry_mode': 'file_event',
        'detection_rule_ids': ('100131', '550', '553', '554'),
        'description': 'Đổi tên file và ghi ransom note mô phỏng; yêu cầu telemetry thao tác file.',
    },
    # EP-03 Beacon + simulated exfiltration
    'http-beacon-seq1-000000000017': {
        'id': 'real-ep03-beacon-1-v1',
        'version': REAL_VERSION,
        'source_revisions': _rev('http-beacon-seq1-000000000017'),
        'telemetry_mode': 'network_event',
        'detection_rule_ids': ('100135',),
        'description': 'Heartbeat HTTP mô phỏng C2 (lượt 1); yêu cầu telemetry kết nối mạng Sysmon ID 3.',
    },
    'http-beacon-seq2-000000000018': {
        'id': 'real-ep03-beacon-2-v1',
        'version': REAL_VERSION,
        'source_revisions': _rev('http-beacon-seq2-000000000018'),
        'telemetry_mode': 'network_event',
        'detection_rule_ids': ('100135',),
        'description': 'Heartbeat HTTP mô phỏng C2 (lượt 2); yêu cầu telemetry kết nối mạng Sysmon ID 3.',
    },
    'http-beacon-seq3-000000000019': {
        'id': 'real-ep03-beacon-3-v1',
        'version': REAL_VERSION,
        'source_revisions': _rev('http-beacon-seq3-000000000019'),
        'telemetry_mode': 'network_event',
        'detection_rule_ids': ('100135',),
        'description': 'Heartbeat HTTP mô phỏng C2 (lượt 3); yêu cầu telemetry kết nối mạng Sysmon ID 3.',
    },
    'http-beacon-seq4-000000000020': {
        'id': 'real-ep03-beacon-4-v1',
        'version': REAL_VERSION,
        'source_revisions': _rev('http-beacon-seq4-000000000020'),
        'telemetry_mode': 'network_event',
        'detection_rule_ids': ('100135',),
        'description': 'Heartbeat HTTP mô phỏng C2 (lượt 4); yêu cầu telemetry kết nối mạng Sysmon ID 3.',
    },
    'http-beacon-seq5-000000000021': {
        'id': 'real-ep03-beacon-5-v1',
        'version': REAL_VERSION,
        'source_revisions': _rev('http-beacon-seq5-000000000021'),
        'telemetry_mode': 'network_event',
        'detection_rule_ids': ('100135',),
        'description': 'Heartbeat HTTP mô phỏng C2 (lượt 5); yêu cầu telemetry kết nối mạng Sysmon ID 3.',
    },
    'exfil-send-000000000023': {
        'id': 'real-ep03-exfil-send-v1',
        'version': REAL_VERSION,
        'source_revisions': _rev('exfil-send-000000000023'),
        'telemetry_mode': 'network_event',
        'detection_rule_ids': ('100135',),
        'description': 'Truyền file mô phỏng tới receiver nội bộ; yêu cầu telemetry kết nối mạng và rule C2/exfil.',
    },
    # WEB-01 DVWA SQLi + Reflected XSS
    'sqli-union-probe-000000000012': {
        'id': 'real-web01-sqli-union-v1',
        'version': REAL_VERSION,
        'source_revisions': _rev('sqli-union-probe-000000000012'),
        'telemetry_mode': 'web_access',
        'detection_rule_ids': ('31103', '31152', '100421', '100422', '100423', '100432'),
        'description': 'SQL Injection probe trên DVWA; chỉ công nhận rule tấn công web/SQLi từ log Apache.',
    },
    'xss-reflection-000000000013': {
        'id': 'real-web01-xss-reflect-v1',
        'version': REAL_VERSION,
        'source_revisions': _rev('xss-reflection-000000000013'),
        'telemetry_mode': 'web_access',
        'detection_rule_ids': ('31105', '100431'),
        'description': 'Reflected XSS request tới DVWA; yêu cầu log web/Apache và rule XSS.',
    },
    'xss-browser-exec-000000000014': {
        'id': 'real-web01-xss-browser-v1',
        'version': REAL_VERSION,
        'source_revisions': _rev('xss-browser-exec-000000000014'),
        'telemetry_mode': 'web_access',
        'detection_rule_ids': ('31105', '100431'),
        'description': 'Chứng minh thực thi XSS trên trình duyệt; đối chiếu log web và rule XSS.',
    },
    # WEB-02 DVWA Brute Force
    'brute-wrong-attempts-000000000015': {
        'id': 'real-web02-brute-wrong-v1',
        'version': REAL_VERSION,
        'source_revisions': _rev('brute-wrong-attempts-000000000015'),
        'telemetry_mode': 'web_access',
        'detection_rule_ids': ('31151', '100402', '100422', '120622'),
        'description': 'Chuỗi thử sai mật khẩu DVWA; yêu cầu bằng chứng web Apache và rule brute force web.',
    },
    'brute-final-attempt-000000000016': {
        'id': 'real-web02-brute-final-v1',
        'version': REAL_VERSION,
        'source_revisions': _rev('brute-final-attempt-000000000016'),
        'telemetry_mode': 'web_access',
        'detection_rule_ids': ('31151', '100402', '100422', '120622'),
        'description': 'Lượt đăng nhập thứ 5 trong chuỗi brute force DVWA; không tính rule tiến trình thành phát hiện web.',
    },
}

_FILE_REV = _file_lifecycle_revision()
for _fid in ('file-lifecycle-2', 'file-lifecycle-3', 'file-lifecycle-4', 'file-lifecycle-5'):
    REAL_CRITERIA[_fid] = {
        'id': f'real-{_fid}-v1',
        'version': REAL_VERSION,
        'source_revisions': (_FILE_REV,) if _FILE_REV else (),
        'telemetry_mode': 'file_event',
        'detection_rule_ids': ('550', '553', '554'),
        'description': 'Thao tác file trong namespace lab; yêu cầu telemetry FIM/Sysmon file.',
    }


def _step_label(items):
    indices = sorted({str(x.get('index')) for x in items if x.get('index') is not None})
    return 'Bước ' + ', '.join(indices) if indices else 'Các bước kiểm thử'


def _build_improvements(traces, rows, report, distribution, excluded_failed, excluded_unrun):
    collection = report.get('collection') or {}
    if collection.get('fixture') is True:
        improvements = []
        reasons = {trace['reason'] for trace in traces}
        if 'no_reviewed_criteria' in reasons:
            improvements.append({
                'title': 'Xác minh tiêu chí phát hiện',
                'impact': 'Cảnh báo liên kết chưa chứng minh phát hiện hành vi.',
                'action': 'Rà soát ngữ nghĩa và ghim phiên bản tiêu chí vào hồ sơ bằng chứng.',
                'verify': 'Đối chiếu mẫu dương và mẫu lành tính đã lưu theo cùng phiên bản.',
            })
        if reasons & {'insufficient_telemetry', 'unresolved_fixture_alert'} or distribution['no_detection_observed']:
            improvements.append({
                'title': 'Đối chiếu phạm vi telemetry',
                'impact': 'Không thấy cảnh báo trong hồ sơ không chứng minh SOC bỏ sót.',
                'action': 'Đối chiếu nguồn, danh tính và cửa sổ thu thập với tiêu chí.',
                'verify': 'Kiểm tra tham chiếu bản ghi và trạng thái thu thập đã hoàn tất.',
            })
        return improvements

    improvements = []
    by_reason = {}
    for t in traces:
        by_reason.setdefault(t['reason'], []).append(t)

    # 1. Missing web/Apache telemetry for DVWA or web tests
    if 'missing_web_telemetry_in_window' in by_reason:
        items = by_reason['missing_web_telemetry_in_window']
        has_proc = any(t.get('process_only_rules') for t in items)
        proc_rules = sorted({rid for t in items for rid in (t.get('process_only_rules') or [])})
        impact = (
            f'Đã ghi nhận tiến trình thực thi (rule {", ".join(proc_rules)}), nhưng chưa đối chiếu được chuỗi tấn công web với bằng chứng Apache/DVWA trong cửa sổ phiên ({_step_label(items)}).'
            if has_proc else
            f'Chưa ghi nhận sự kiện truy cập web/Apache cho {_step_label(items)} trong cửa sổ thu thập của phiên.'
        )
        improvements.append({
            'title': 'Bổ sung bằng chứng log web và rule cho DVWA',
            'impact': impact,
            'action': 'Kiểm tra luồng thu thập access.log (hoặc soc_web) từ máy mục tiêu tới Wazuh Manager và xác nhận đã bật rule phát hiện cho đường dẫn /dvwa/ (rule webflood hiện chỉ khớp /lab/).',
            'verify': 'Thu thập lại telemetry của phiên và xác nhận có sự kiện decoder web/apache hoặc soc_web gắn đúng thời điểm kiểm thử.',
        })

    # 2. Missing file telemetry (EP-02 / FILE-06)
    if 'missing_file_telemetry_in_window' in by_reason:
        items = by_reason['missing_file_telemetry_in_window']
        improvements.append({
            'title': 'Bổ sung telemetry thao tác file từ endpoint',
            'impact': f'Mới có tín hiệu tiến trình chạy lệnh ở {_step_label(items)}, thiếu sự kiện Sysmon Event ID 11/23 hoặc FIM (syscheck) nên chưa đủ căn cứ kết luận phát hiện hành vi file.',
            'action': 'Kiểm tra cấu hình Sysmon ghi nhận tạo/đổi tên file hoặc đường dẫn giám sát Wazuh syscheck cho thư mục lab, cùng rule phát hiện chỉnh sửa/ransom note.',
            'verify': 'Kiểm tra bảng bằng chứng có sự kiện Sysmon Event ID 11 hoặc FIM gắn với tiến trình của bước kiểm thử.',
        })

    # 3. Missing network telemetry (EP-03)
    if 'missing_network_telemetry_in_window' in by_reason:
        items = by_reason['missing_network_telemetry_in_window']
        improvements.append({
            'title': 'Kiểm tra telemetry mạng và phạm vi rule C2/exfil',
            'impact': f'Receiver nội bộ hoặc endpoint đã ghi nhận gửi dữ liệu ở {_step_label(items)}, nhưng thiếu sự kiện mạng Sysmon Event ID 3 tại Wazuh; rule 100135 hiện chỉ khớp 127.0.0.1:8081.',
            'action': 'Xác minh Sysmon Event ID 3 được đẩy về Wazuh cho tiến trình PowerShell và rà soát lại IP/cổng đích trong rule T1041 nếu receiver chạy trên địa chỉ LAN khác localhost.',
            'verify': 'Đối chiếu bảng bằng chứng để thấy sự kiện kết nối mạng gắn đúng PID của bước gửi beacon/truyền file.',
        })

    # 4. Telemetry present, no detection rule fired
    if 'process_telemetry_observed_without_detection_rule' in by_reason or 'web_telemetry_observed_without_detection_rule' in by_reason or 'file_telemetry_observed_without_detection_rule' in by_reason or 'network_telemetry_observed_without_detection_rule' in by_reason:
        items = (
            by_reason.get('process_telemetry_observed_without_detection_rule', [])
            + by_reason.get('web_telemetry_observed_without_detection_rule', [])
            + by_reason.get('file_telemetry_observed_without_detection_rule', [])
            + by_reason.get('network_telemetry_observed_without_detection_rule', [])
        )
        improvements.append({
            'title': 'Bổ sung hoặc tinh chỉnh rule phát hiện cho kỹ thuật chưa có cảnh báo',
            'impact': f'{_step_label(items)} đã có log nguồn tương quan với phiên nhưng chưa kích hoạt rule phát hiện hành vi theo tiêu chí đã ghim.',
            'action': 'Rà soát rule Wazuh tương ứng kỹ thuật đang thử (kiểm tra trạng thái bật/tắt và điều kiện khớp lệnh/đường dẫn) rồi thử nghiệm thêm rule phát hiện phù hợp.',
            'verify': 'Đánh giá lại trên cùng dữ liệu phiên và đối chiếu với hoạt động quản trị hợp lệ để tránh cảnh báo giả.',
        })

    # 5. Unpinned / missing criteria for non-fixed catalog abilities
    if 'no_reviewed_criteria' in by_reason:
        items = by_reason['no_reviewed_criteria']
        improvements.append({
            'title': 'Xây dựng tiêu chí phát hiện cho ability chưa ghim',
            'impact': f'{_step_label(items)} dùng ability chưa có tiêu chí rule và telemetry được rà soát, nên bộ đánh giá chưa kết luận được phát hiện SOC.',
            'action': 'Xác định log nguồn bắt buộc, rule Wazuh đúng ngữ nghĩa và phiên bản hash của ability để bổ sung vào bộ tiêu chí.',
            'verify': 'Chạy đánh giá lại phiên sau khi ghim tiêu chí mới và kiểm tra độ chính xác trên mẫu sạch.',
        })

    # 6. Collector / identity / ambiguity / revision issues
    if 'identity_unverified' in by_reason:
        improvements.append({
            'title': 'Xác minh danh tính agent cho cửa sổ phiên',
            'impact': 'Danh tính agent chưa được chứng thực tại thời điểm phiên nên các alert không được gán chắc chắn vào bước kiểm thử.',
            'action': 'Kiểm tra kết nối Wazuh API hoặc bổ sung binding lịch sử đã xác thực agent ID, IP và khoảng thời gian hiệu lực.',
            'verify': 'Thu thập lại telemetry để xác nhận trường identity_policy ở trạng thái đã xác minh.',
        })
    if 'ambiguous_detection_alert' in by_reason:
        items = by_reason['ambiguous_detection_alert']
        improvements.append({
            'title': 'Làm rõ liên kết giữa cảnh báo ứng viên và bước thực thi',
            'impact': f'Có cảnh báo phù hợp tiêu chí trong cửa sổ thời gian của {_step_label(items)} nhưng thiếu định danh liên kết duy nhất (GUID/PID/marker).',
            'action': 'Kiểm tra nguyên nhân trùng execution hoặc thiếu ProcessGuid/link_id trong log trước khi gán cảnh báo cho bước.',
            'verify': 'Đối chiếu danh sách bằng chứng chi tiết theo từng PID và thời điểm dispatch.',
        })
    if 'collector_error' in by_reason or 'collection_incomplete' in by_reason or 'query_truncated' in by_reason or 'ingest_pending' in by_reason:
        err_code = (collection.get('error') or {}).get('code') or collection.get('status')
        improvements.append({
            'title': 'Hoàn tất thu thập dữ liệu từ Wazuh',
            'impact': f'Quá trình thu thập telemetry chưa hoàn chỉnh ({err_code}), không thể kết luận SOC bỏ sót.',
            'action': 'Kiểm tra trạng thái kết nối Wazuh Indexer, tăng giới hạn sự kiện nếu bị cắt hoặc đợi hết thời gian chờ ingest rồi bấm Thu thập lại telemetry.',
            'verify': 'Xác nhận trạng thái thu thập chuyển sang Đã thu thập và không bị cắt dữ liệu.',
        })
    if 'source_revision_mismatch' in by_reason:
        items = by_reason['source_revision_mismatch']
        improvements.append({
            'title': 'Rà soát lại tiêu chí do mã nguồn ability đã thay đổi',
            'impact': f'Mã nguồn hoặc hash ability ở {_step_label(items)} khác với phiên bản đã ghim trong tiêu chí.',
            'action': 'Kiểm tra diff của ability trong catalog và cập nhật phiên bản tiêu chí tương ứng.',
            'verify': 'Xác nhận hash nguồn khớp với tiêu chí trước khi đánh giá lại.',
        })

    # 7. Failed execution steps & unverified endpoint behavior
    if excluded_failed > 0:
        failed_rows = [r for r in rows if r.get('role') == 'test' and not r.get('command_success') and r.get('command_status') in ('failed', 'error', 'completed')]
        improvements.append({
            'title': 'Khắc phục bước kiểm thử thực thi thất bại',
            'impact': f'{_step_label(failed_rows)} thực thi không thành công nên đã được loại khỏi mẫu số đánh giá SOC.',
            'action': 'Xem chi tiết lỗi thực thi hoặc quyền chạy lệnh trên Sandcat trước khi chạy lại kịch bản.',
            'verify': 'Đảm bảo lệnh mục tiêu hoàn tất với exit code 0 và đầy đủ output.',
        })
    unverified_test = [r for r in rows if r.get('role') == 'test' and r.get('command_success') and r.get('behavior_status') == 'unknown']
    if unverified_test and not collection.get('fixture'):
        # Only raise behavior-verification gap when steps actually completed but no behavior facts matched.
        improvements.append({
            'title': 'Bổ sung kiểm chứng hành vi đầu cuối',
            'impact': f'{_step_label(unverified_test)} đã chạy xong lệnh nhưng chưa có bằng chứng xác minh hành vi mục tiêu thực sự xảy ra.',
            'action': 'Kiểm tra output không bị cắt ngắn hoặc bổ sung adapter kiểm chứng output/trạng thái đặc thù cho ability này.',
            'verify': 'Xác nhận cột Thực thi được xác minh hiển thị trạng thái đã đối chiếu hành vi.',
        })

    return improvements


def evaluate(rows, report, *, fixture_criteria=None):
    """Separate detection verdicts from legacy observation and alert association."""
    collection = report.get('collection') or {}
    is_fixture = collection.get('fixture') is True or fixture_criteria is not None
    # Strict separation: fixture mode only uses caller-supplied fixture_criteria
    # AND still requires collection['fixture'] is True; real sessions never pass
    # fixture_criteria and always use REAL_CRITERIA.
    criteria = (fixture_criteria if collection.get('fixture') is True and isinstance(fixture_criteria, dict) else {}) if is_fixture else REAL_CRITERIA

    complete = (
        collection.get('status') == 'complete'
        and collection.get('mode') == 'alerts_and_archives'
        and collection.get('truncated') is False
        and collection.get('ingest_pending') is False
        and not collection.get('error')
    )
    distribution = dict.fromkeys(OUTCOMES, 0)
    excluded_failed = excluded_unrun = 0
    traces = []
    for row in rows:
        if row['role'] != 'test':
            continue
        if not row['command_success']:
            if row['command_status'] in ('failed', 'error', 'completed'):
                excluded_failed += 1
            else:
                excluded_unrun += 1
            continue
        if is_fixture:
            outcome, reason, criterion, refs = _verdict_fixture(row, report, criteria, complete)
            extra = {}
        else:
            outcome, reason, criterion, refs, extra = _verdict_real(row, report, criteria)
        distribution[outcome] += 1
        trace = {
            'index': row['index'],
            'step_id': row['step_id'],
            'ability_id': row['ability_id'],
            'status': outcome,
            'reason': reason,
            'criterion': criterion,
            'evidence': refs,
        }
        trace.update(extra)
        traces.append(trace)

    eligible = len(traces)
    evaluated = eligible - distribution['not_evaluable']
    improvements = _build_improvements(traces, rows, report, distribution, excluded_failed, excluded_unrun)
    registry_version = FIXTURE_VERSION if is_fixture else REAL_VERSION
    return {
        'version': VERSION,
        'criteria_version': registry_version,
        'summary': (
            f'Đã kiểm tra {evaluated}/{eligible} thao tác chính hoàn tất.'
            if eligible else 'Không có thao tác chính hoàn tất để đánh giá.'
        ),
        'distribution': distribution,
        'eligible': eligible,
        'evaluated': evaluated,
        'excluded_failed': excluded_failed,
        'excluded_unrun': excluded_unrun,
        'improvements': improvements,
        'rows': traces,
    }


def _verdict_fixture(row, report, criteria, complete):
    criterion = criteria.get(row['ability_id'])
    if (
        not isinstance(criterion, dict)
        or criterion.get('version') != FIXTURE_VERSION
        or not all(isinstance(criterion.get(key), str) and criterion[key].strip() for key in ('id', 'rule_id', 'channel', 'event_id'))
    ):
        return 'not_evaluable', 'no_reviewed_criteria', None, []
    pinned = {key: criterion[key] for key in ('id', 'version', 'rule_id', 'channel', 'event_id')}
    alerts, archives, unresolved = {}, {}, {}
    if ((report.get('collection') or {}).get('identity_policy') or {}).get('verified') is True:
        for event in report.get('evidence') or []:
            correlation = event.get('correlation') or {}
            source = event.get('source') or {}
            index, doc_id = event.get('index'), event.get('document_id')
            if (
                event.get('test_marker')
                or source.get('component') in ('execution', 'scenario', 'survey')
                or not isinstance(index, str)
                or (source.get('channel'), source.get('event_id')) != (pinned['channel'], pinned['event_id'])
            ):
                continue
            assigned = correlation.get('step_index')
            linked = correlation.get('ambiguous') is False and correlation.get('explicit_conflict') is False
            traceable = isinstance(doc_id, str) and bool(doc_id.strip())
            rule = (event.get('rule') or {}).get('id')
            if index.startswith('wazuh-alerts-') and rule == pinned['rule_id']:
                if linked and assigned is not None and assigned != row['index']:
                    continue
                if linked and assigned == row['index'] and traceable:
                    alerts[index, doc_id] = {'index': index, 'document_id': doc_id, 'rule_id': rule}
                else:
                    key = (index, doc_id if traceable else '')
                    unresolved[key] = {'index': index, 'document_id': key[1] or None, 'rule_id': rule}
            elif index.startswith('wazuh-archives-') and linked and assigned == row['index'] and traceable:
                archives[index, doc_id] = {'index': index, 'document_id': doc_id}
    if alerts:
        return 'detected', 'fixture_rule_matched', pinned, [alerts[key] for key in sorted(alerts)]
    if unresolved:
        return 'not_evaluable', 'unresolved_fixture_alert', pinned, [unresolved[key] for key in sorted(unresolved)]
    if complete and archives:
        return 'no_detection_observed', 'fixture_source_observed_without_rule', pinned, [archives[key] for key in sorted(archives)]
    return 'not_evaluable', 'insufficient_telemetry', pinned, []


def _is_web_event(event):
    src = event.get('source') or {}
    loc = str(src.get('location') or '').lower()
    ch = str(src.get('channel') or '').lower()
    comp = str(src.get('component') or '').lower()
    return any(tok in s for s in (loc, ch, comp) for tok in ('soc_web', 'apache', 'web-access', 'httpd', 'nginx'))


def _is_file_event(event):
    src = event.get('source') or {}
    loc = str(src.get('location') or '').lower()
    ch = str(src.get('channel') or '')
    eid = str(src.get('event_id') or '')
    return ('Sysmon' in ch and eid in ('11', '23', '26')) or 'syscheck' in loc


def _is_network_event(event):
    src = event.get('source') or {}
    ch = str(src.get('channel') or '')
    eid = str(src.get('event_id') or '')
    return 'Sysmon' in ch and eid == '3'


def _is_process_telemetry(event):
    src = event.get('source') or {}
    ch = str(src.get('channel') or '')
    eid = str(src.get('event_id') or '')
    return ('Sysmon' in ch and eid == '1') or (ch == 'Security' and eid == '4688') or ('PowerShell' in ch and eid == '4104')


def _verdict_real(row, report, criteria):
    criterion = criteria.get(row.get('ability_id'))
    if not isinstance(criterion, dict) or criterion.get('version') != REAL_VERSION:
        return 'not_evaluable', 'no_reviewed_criteria', None, [], {}

    pinned = {
        'id': criterion['id'],
        'version': criterion['version'],
        'telemetry_mode': criterion['telemetry_mode'],
        'detection_rule_ids': list(criterion['detection_rule_ids']),
        'source_revisions': list(criterion.get('source_revisions') or ()),
    }

    collection = report.get('collection') or {}
    if (collection.get('identity_policy') or {}).get('verified') is not True:
        return 'not_evaluable', 'identity_unverified', pinned, [], {}

    rev = row.get('source_revision')
    if criterion.get('source_revisions') and rev not in criterion['source_revisions']:
        return 'not_evaluable', 'source_revision_mismatch', pinned, [], {}

    rule_targets = set(criterion['detection_rule_ids'])
    detected_alerts = {}
    ambiguous_alerts = {}
    step_telemetry = {}
    step_process_rules = set()
    window_web = {}
    window_file = {}
    window_net = {}

    for event in report.get('evidence') or []:
        src = event.get('source') or {}
        if event.get('test_marker') or src.get('component') in ('execution', 'scenario', 'survey'):
            continue
        index, doc_id = event.get('index'), event.get('document_id')
        if not isinstance(index, str):
            continue
        corr = event.get('correlation') or {}
        assigned = corr.get('step_index')
        linked = corr.get('ambiguous') is False and corr.get('explicit_conflict') is False
        traceable = isinstance(doc_id, str) and bool(doc_id.strip())
        rule_id = str((event.get('rule') or {}).get('id') or '')

        if index.startswith('wazuh-alerts-') and rule_id in rule_targets:
            if linked and assigned is not None and assigned != row['index']:
                pass
            elif linked and assigned == row['index'] and traceable:
                detected_alerts[index, doc_id] = {'index': index, 'document_id': doc_id, 'rule_id': rule_id}
            else:
                key = (index, doc_id if traceable else '')
                ambiguous_alerts[key] = {'index': index, 'document_id': key[1] or None, 'rule_id': rule_id}

        if linked and assigned == row['index'] and traceable:
            if _is_process_telemetry(event):
                step_telemetry[index, doc_id] = {'index': index, 'document_id': doc_id, 'rule_id': rule_id or None}
                if rule_id:
                    step_process_rules.add(rule_id)
            if _is_file_event(event):
                window_file[index, doc_id] = {'index': index, 'document_id': doc_id, 'rule_id': rule_id or None}
            if _is_network_event(event):
                window_net[index, doc_id] = {'index': index, 'document_id': doc_id, 'rule_id': rule_id or None}
            if _is_web_event(event):
                window_web[index, doc_id] = {'index': index, 'document_id': doc_id, 'rule_id': rule_id or None}

    if detected_alerts:
        return 'detected', 'semantic_rule_matched', pinned, [detected_alerts[k] for k in sorted(detected_alerts)], {}

    if ambiguous_alerts:
        return 'not_evaluable', 'ambiguous_detection_alert', pinned, [ambiguous_alerts[k] for k in sorted(ambiguous_alerts)], {}

    if collection.get('error'):
        return 'not_evaluable', 'collector_error', pinned, [], {}
    if collection.get('ingest_pending') or collection.get('status') in ('queued', 'collecting', 'watching_execution', 'waiting_ingest'):
        return 'not_evaluable', 'ingest_pending', pinned, [], {}
    if collection.get('truncated'):
        return 'not_evaluable', 'query_truncated', pinned, [], {}
    if collection.get('status') != 'complete':
        return 'not_evaluable', 'collection_incomplete', pinned, [], {}

    mode = criterion['telemetry_mode']
    has_archives = collection.get('mode') == 'alerts_and_archives'
    proc_refs = [step_telemetry[k] for k in sorted(step_telemetry)]
    extra = {'process_only_rules': sorted(step_process_rules)} if step_process_rules else {}

    if mode == 'process_or_script':
        if proc_refs:
            return 'no_detection_observed', 'process_telemetry_observed_without_detection_rule', pinned, proc_refs, {}
        if has_archives:
            return 'not_evaluable', 'missing_process_telemetry_in_window', pinned, [], {}
        return 'not_evaluable', 'missing_process_telemetry', pinned, [], {}

    if mode == 'web_access':
        if window_web:
            return 'no_detection_observed', 'web_telemetry_observed_without_detection_rule', pinned, [window_web[k] for k in sorted(window_web)], {}
        if has_archives:
            return 'not_evaluable', 'missing_web_telemetry_in_window', pinned, [], {}
        return 'not_evaluable', 'missing_web_telemetry_in_window', pinned, proc_refs, extra

    if mode == 'file_event':
        if window_file:
            return 'no_detection_observed', 'file_telemetry_observed_without_detection_rule', pinned, [window_file[k] for k in sorted(window_file)], {}
        if has_archives:
            return 'not_evaluable', 'missing_file_telemetry_in_window', pinned, [], {}
        return 'not_evaluable', 'missing_file_telemetry_in_window', pinned, proc_refs, extra

    if mode == 'network_event':
        if window_net:
            return 'no_detection_observed', 'network_telemetry_observed_without_detection_rule', pinned, [window_net[k] for k in sorted(window_net)], {}
        if has_archives:
            return 'not_evaluable', 'missing_network_telemetry_in_window', pinned, [], {}
        return 'not_evaluable', 'missing_network_telemetry_in_window', pinned, proc_refs, extra

    return 'not_evaluable', 'unsupported_telemetry_mode', pinned, [], {}
