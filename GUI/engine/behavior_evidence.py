"""Deterministic interpretation of reviewed demo outputs. No execution or LLM."""
import hashlib
import json
import re
from datetime import datetime, timedelta
from .runtime_fixed_cases import CASE_CHAINS


def _in_interval(receipt, step):
    try:
        t = lambda v: datetime.fromisoformat(v.replace('Z', '+00:00'))
        return t(step['collected_at']) - timedelta(seconds=5) <= t(receipt['received_at']) <= t(step['finished_at']) + timedelta(seconds=5)
    except (KeyError, TypeError, ValueError):
        return False


def _ep02_hashes(text):
    return {
        p.casefold(): h.lower()
        for h, p in re.findall(r'(?m)^([A-Fa-f0-9]{64})\s+(C:\\SOC-Lab\\EP02\\demo\\[^\r\n]+)$', text or '')
    }


def summarize(record):
    preview = record.get('preflight', {}).get('steps', [])
    ids = [p.get('source_ability_id') for p in preview]
    case = next((key for key, chain in CASE_CHAINS.items() if ids == chain), None)
    if ids == ['file-lifecycle-' + str(i) for i in range(1, 7)] and record.get('preflight', {}).get('fixed_case') == 'FILE-06':
        case = 'FILE-06'
    rows = []
    outputs = {}
    steps = record.get('steps', [])
    for s in steps:
        value = s.get('stdout') or ''
        outputs[s['index']] = value if isinstance(value, str) else ''
    bound = record.get('preflight', {}).get('policy', {}).get('max_output_bytes', 16384)
    split_mode = bool(case) and len(steps) == len(ids)

    for s in steps:
        index = s['index']
        ability_id = ids[index - 1] if 0 < index <= len(ids) else None
        out = outputs[index]
        row = {
            'index': index,
            'ability_id': ability_id,
            'status': 'unknown',
            'basis': 'endpoint_command_output',
            'facts': {},
            'output_sha256': hashlib.sha256(out.encode()).hexdigest(),
            'output_may_be_truncated': len(out.encode()) >= bound,
            'reason': 'Không có bằng chứng hành vi theo contract demo.',
        }
        success = s.get('state') == 'completed' and str(s.get('exit_code')) == '0'
        if case and success and out and not row['output_may_be_truncated']:
            facts = {}
            if case == 'FILE-06':
                try:
                    payload = json.loads(out.strip())
                    f = payload.get('facts', {})
                    valid = {
                        1: f.get('files') == 3,
                        2: len(f.get('hashes', {})) == 3,
                        3: f.get('changed') is True and bool(f.get('before')) and f.get('before') != f.get('after'),
                        4: f.get('hash_matched') is True,
                        5: f.get('hash_matched') is True and f.get('old_name_absent') is True,
                        6: f.get('namespace_removed') is True,
                    }.get(index, False)
                    if payload.get('kind') == 'file_lifecycle_v1' and payload.get('run_id') == record.get('scenario_job_id') and payload.get('step') == index and payload.get('ok') is True and valid:
                        facts = f
                except (ValueError, TypeError, AttributeError):
                    pass
            elif case == 'EP-01':
                markers_by_ability = {
                    'f8de05d1741dcc468f772ab0ff4dac72': ('Image Name', 'PID'),
                    'a6bff7612c9f5dec9c44574181feac26': ('Status', 'Name'),
                    'dca8b042fcdffcc1f5cddcff4122c434': ('Host Name', 'OS Name'),
                    'feaced8f-f43f-452a-9500-a5219488abb8': ('AccountType', 'SID'),
                    '670f7a429a198da72915103c264bded4': ('Share name', 'Resource'),
                    'e06fb51c7690053f4bee3efd998a621b': ('Active Connections',),
                }
                req = markers_by_ability.get(ability_id, ('UNSUPPORTED',))
                if all(m in out for m in req):
                    facts = {
                        'inventory_output_present': True,
                        'nonempty_lines': len([x for x in out.splitlines() if x.strip()]),
                    }
            elif case == 'EP-02':
                prefix = 'c:\\soc-lab\\ep02\\demo\\'
                if split_mode:
                    if ability_id == 'lab-dir-create-000000000004' and 'EP02_DIR_OK' in out:
                        facts = {'lab_dir_created': True}
                    elif ability_id == 'lab-files-hash-000000000005':
                        before = _ep02_hashes(out)
                        if 'EP02_SETUP_OK files=3' in out and len(before) == 3:
                            facts = {'baseline_hashes': before}
                    elif ability_id == 'ransom-append-000000000006':
                        m = re.search(r'EP02_APPEND_OK\s+hash_before=([A-Fa-f0-9]{64})\s+hash_after=([A-Fa-f0-9]{64})\s+changed=True', out)
                        if m and m[1].lower() != m[2].lower():
                            facts = {'content_hash_changed': True}
                    elif ability_id == 'ransom-rename-note-000000000007':
                        lower = out.lower()
                        if 'EP02_MUTATE_OK files=4' in out and 'readme_read_me.txt' in lower and 'b_renamed.txt' in lower:
                            facts = {'rename_reported': True, 'note_file_present': True}
                    elif ability_id == 'scoped-cleanup-000000000003' and re.search(r'(?m)^EP02_CLEANUP_OK namespace_removed\s*$', out):
                        facts = {'namespace_removal_reported': True}
                else:
                    before = _ep02_hashes(outputs.get(1, ''))
                    after = _ep02_hashes(out)
                    if index == 1 and 'EP02_SETUP_OK files=3' in out and len(before) == 3:
                        facts = {'baseline_hashes': before}
                    elif index == 2 and 'EP02_MUTATE_OK files=4' in out:
                        changed = bool(before.get(prefix + 'a_master.txt') and after.get(prefix + 'a_master.txt') and before[prefix + 'a_master.txt'] != after[prefix + 'a_master.txt'])
                        renamed = bool(before.get(prefix + 'b_master.txt') and after.get(prefix + 'b_renamed.txt') == before[prefix + 'b_master.txt'])
                        if changed and renamed and prefix + 'readme_read_me.txt' in after:
                            facts = {'content_hash_changed': True, 'rename_hash_preserved': True, 'note_file_present': True}
                    elif index == 3 and re.search(r'(?m)^EP02_CLEANUP_OK namespace_removed\s*$', out):
                        facts = {'namespace_removal_reported': True}
            elif case == 'EP-03':
                receipts = (record.get('receiver_receipts') or {}).get('receipts', [])
                if split_mode:
                    beacon_match = re.match(r'^http-beacon-seq([1-5])-', ability_id or '')
                    if beacon_match:
                        seq_num = beacon_match[1]
                        if f'EP03_BEACON seq={seq_num} status=200' in out:
                            matched = [r for r in receipts if r.get('kind') == 'beacon' and str(r.get('seq')) == seq_num and _in_interval(r, s)]
                            if matched:
                                facts = {'endpoint_accepted': 1, 'receiver_distinct_sequences': 1, 'seq': int(seq_num)}
                                row['basis'] = 'endpoint_output_and_receiver_receipt'
                            else:
                                facts = {'endpoint_accepted': 1, 'seq': int(seq_num)}
                    elif ability_id == 'exfil-prep-000000000022':
                        prep = re.search(r'EP03_FILE_READY sha=([A-Fa-f0-9]{64}) bytes=(\d+)', out)
                        if prep and 0 < int(prep[2]) <= 65536:
                            facts = {'bytes': int(prep[2]), 'sha256_prepared': True}
                    elif ability_id == 'exfil-send-000000000023':
                        sent = re.search(r'EP03_EXFIL_SENT sha=([A-Fa-f0-9]{64}) bytes=(\d+) status=200', out)
                        if sent:
                            match = [
                                r for r in receipts
                                if r.get('kind') == 'exfil' and _in_interval(r, s)
                                and str(r.get('sha256', '')).lower() == sent[1].lower()
                                and str(r.get('declared_sha256', '')).lower() == sent[1].lower()
                                and r.get('bytes') == int(sent[2]) and 0 < int(sent[2]) <= 65536
                            ]
                            if len(match) == 1:
                                facts = {'sha256_matched': True, 'bytes': int(sent[2]), 'receiver_receipt_count': 1}
                                row['basis'] = 'endpoint_output_and_receiver_receipt'
                            else:
                                facts = {'sha256_matched': False, 'bytes': int(sent[2])}
                else:
                    if index == 1 and 'EP03_BEACON_SUMMARY accepted=5 of 5' in out:
                        seq = {str(r.get('seq')) for r in receipts if r.get('kind') == 'beacon' and _in_interval(r, s)}
                        if seq == {'1', '2', '3', '4', '5'}:
                            facts = {'endpoint_accepted': 5, 'receiver_distinct_sequences': 5}
                    elif index == 2:
                        sent = re.search(r'EP03_EXFIL_SENT sha=([A-Fa-f0-9]{64}) bytes=(\d+) status=200', out)
                        if sent:
                            match = [
                                r for r in receipts
                                if r.get('kind') == 'exfil' and _in_interval(r, s)
                                and str(r.get('sha256', '')).lower() == sent[1].lower()
                                and str(r.get('declared_sha256', '')).lower() == sent[1].lower()
                                and r.get('bytes') == int(sent[2]) and 0 < int(sent[2]) <= 65536
                            ]
                            if len(match) == 1:
                                facts = {'sha256_matched': True, 'bytes': int(sent[2]), 'receiver_receipt_count': 1}
                    if facts:
                        row['basis'] = 'endpoint_output_and_receiver_receipt'
                if facts and row['basis'] == 'endpoint_output_and_receiver_receipt':
                    facts['interval_tolerance_seconds'] = 5
            elif case in ('WEB-01', 'WEB-02'):
                if split_mode:
                    if ability_id == 'dvwa-login-page-000000000008':
                        m = re.search(r'DVWA_LOGINPAGE_OK csrf_len=(\d+)', out)
                        if m and int(m[1]) > 0:
                            facts = {'login_page_csrf_verified': True}
                    elif ability_id == 'dvwa-login-post-000000000009' and 'DVWA_SESSION_OK login_verified' in out:
                        facts = {'session_verification_reported': True}
                    elif ability_id == 'dvwa-security-low-000000000010' and 'DVWA_SECURITY_OK security=low' in out:
                        facts = {'security_level': 'low'}
                    elif ability_id == 'sqli-baseline-000000000011':
                        m = re.search(r'WEB01_SQLI_BASELINE baseline_rows=(\d+)', out)
                        if m:
                            facts = {'baseline_rows': int(m[1])}
                    elif ability_id == 'sqli-union-probe-000000000012':
                        m = re.search(r'WEB01_SQLI baseline_rows=(\d+) injected_rows=(\d+)', out)
                        if m and int(m[2]) > int(m[1]) and 'WEB01_SQLI_OK union_rows_exposed' in out:
                            facts = {'baseline_rows': int(m[1]), 'injected_rows': int(m[2])}
                    elif ability_id == 'xss-reflection-000000000013' and 'WEB01_XSS_REFLECTED http_reflection_recorded=True' in out:
                        facts = {'http_reflection_recorded': True, 'http_reflection_alone_accepted': False}
                    elif ability_id == 'xss-browser-exec-000000000014' and all(x in out for x in ('XSS_BROWSER_OK', 'marker_executed title=XSS_EXEC_MARKER', 'WEB01_XSS_OK marker_executed_in_browser')):
                        facts = {'browser_marker_reported': True, 'http_reflection_alone_accepted': False}
                    elif ability_id == 'brute-wrong-attempts-000000000015':
                        attempts = re.findall(r'(?m)^ATTEMPT (\d+) guessed_correctly=(True|False)\s*$', out)
                        if [int(x[0]) for x in attempts] == [1, 2, 3, 4] and all(x[1] == 'False' for x in attempts) and 'WEB02_BRUTE_WRONG attempts=4' in out:
                            facts = {'attempts': 4, 'reported_successes': 0, 'bound': 5}
                    elif ability_id == 'brute-final-attempt-000000000016':
                        attempts = re.findall(r'(?m)^ATTEMPT (\d+) guessed_correctly=(True|False)\s*$', out)
                        if [int(x[0]) for x in attempts] == [5] and 'WEB02_BRUTE_OK attempts=5 hard_bound=5' in out:
                            facts = {'attempts': 1, 'reported_successes': sum(x[1] == 'True' for x in attempts), 'bound': 5}
                else:
                    if index == 1 and 'DVWA_SESSION_OK login_verified security=low' in out:
                        facts = {'session_verification_reported': True, 'security_level': 'low'}
                    elif case == 'WEB-01' and index == 2:
                        m = re.search(r'WEB01_SQLI baseline_rows=(\d+) injected_rows=(\d+)', out)
                        if m and int(m[2]) > int(m[1]) and 'WEB01_SQLI_OK union_rows_exposed' in out:
                            facts = {'baseline_rows': int(m[1]), 'injected_rows': int(m[2])}
                    elif case == 'WEB-01' and index == 3 and all(x in out for x in ('XSS_BROWSER_OK', 'marker_executed title=XSS_EXEC_MARKER', 'WEB01_XSS_OK marker_executed_in_browser')):
                        facts = {'browser_marker_reported': True, 'http_reflection_alone_accepted': False}
                    elif case == 'WEB-02' and index == 2:
                        attempts = re.findall(r'(?m)^ATTEMPT (\d+) guessed_correctly=(True|False)\s*$', out)
                        if [int(x[0]) for x in attempts] == [1, 2, 3, 4, 5] and 'WEB02_BRUTE_OK attempts=5 hard_bound=5' in out:
                            facts = {'attempts': 5, 'reported_successes': sum(x[1] == 'True' for x in attempts), 'bound': 5}

            if facts:
                row.update(
                    status='corroborated' if row['basis'] == 'endpoint_output_and_receiver_receipt' else 'endpoint_reported',
                    facts=facts,
                    reason='Đọc từ output của bước trong execution; không phải xác nhận Wazuh phát hiện.',
                )
        if row['output_may_be_truncated']:
            row['reason'] = 'Output chạm giới hạn; không đánh giá toàn bộ nội dung.'
        rows.append(row)

    cleanup = next(
        (
            r for r in rows
            if r.get('ability_id') in ('scoped-cleanup-000000000003', 'file-lifecycle-6')
            or (case == 'EP-02' and not split_mode and r['index'] == 3)
            or (case == 'FILE-06' and r['index'] == 6)
        ),
        None,
    )
    return {
        'schema_version': 'demo_behavior_evidence_v1',
        'case_id': case,
        'steps': rows,
        'cleanup': {
            'plan_step': 'completed' if cleanup and cleanup['status'] == 'endpoint_reported' else 'unknown' if case in ('EP-02', 'FILE-06') else 'not_defined',
            'postcheck': 'endpoint_reported' if cleanup and cleanup['status'] == 'endpoint_reported' else 'unknown',
            'caldera_hook': record.get('cleanup', 'unknown'),
        },
        'limitation': 'Endpoint-reported assertions are not independent ground truth or a SOC detection verdict.',
    }
