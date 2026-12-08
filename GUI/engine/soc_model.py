"""Aggregate SOC assessment over every saved run that completed at least one step.

Read-only: no network, execution or history writes. Verdicts are never invented; they are the saved
`detection_evaluation_v1` rows of each telemetry report, counted as they are.
"""
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from tools import evaluate_soc_suite as suite

TACTICS = (
    ('TA0043', 'Reconnaissance', 'Trinh sát'), ('TA0042', 'Resource Development', 'Chuẩn bị tài nguyên'),
    ('TA0001', 'Initial Access', 'Xâm nhập ban đầu'), ('TA0002', 'Execution', 'Thực thi mã'),
    ('TA0003', 'Persistence', 'Duy trì truy cập'), ('TA0004', 'Privilege Escalation', 'Leo thang đặc quyền'),
    ('TA0005', 'Defense Evasion', 'Né tránh phòng thủ'), ('TA0006', 'Credential Access', 'Lấy thông tin đăng nhập'),
    ('TA0007', 'Discovery', 'Khám phá hệ thống'), ('TA0008', 'Lateral Movement', 'Di chuyển ngang'),
    ('TA0009', 'Collection', 'Thu thập dữ liệu'), ('TA0011', 'Command and Control', 'Điều khiển từ xa'),
    ('TA0010', 'Exfiltration', 'Đưa dữ liệu ra ngoài'), ('TA0040', 'Impact', 'Tác động đến dữ liệu'),
)
# One primary tactic per technique, from the public MITRE ATT&CK catalogue (many techniques span several).
TECH_TACTIC = {
    'T1078': 'TA0001', 'T1190': 'TA0001',
    'T1059.007': 'TA0002', 'T1059.003': 'TA0002', 'T1059.001': 'TA0002', 'T1047': 'TA0002', 'T1105': 'TA0011',
    'T1053.005': 'TA0003', 'T1543.003': 'TA0003', 'T1136.001': 'TA0003', 'T1037.001': 'TA0003', 'T1574.011': 'TA0003',
    'T1547.001': 'TA0003', 'T1547.002': 'TA0003', 'T1547.004': 'TA0003', 'T1547.009': 'TA0003', 'T1547.014': 'TA0003',
    'T1546.003': 'TA0003', 'T1546.009': 'TA0003', 'T1546.010': 'TA0003', 'T1546.011': 'TA0003', 'T1546.012': 'TA0003',
    'T1546.013': 'TA0003', 'T1546.018': 'TA0003',
    'T1112': 'TA0005', 'T1110.001': 'TA0006',
    'T1007': 'TA0007', 'T1016': 'TA0007', 'T1018': 'TA0007', 'T1033': 'TA0007', 'T1049': 'TA0007', 'T1057': 'TA0007',
    'T1082': 'TA0007', 'T1083': 'TA0007', 'T1087.001': 'TA0007', 'T1087.002': 'TA0007', 'T1135': 'TA0007', 'T1518': 'TA0007',
    'T1518.001': 'TA0007', 'T1071.001': 'TA0011', 'T1041': 'TA0010', 'T1565.001': 'TA0040',
}
TACTICS = TACTICS + (('OTHER', 'Other', 'Chưa phân giai đoạn'),)
TACTIC_NAMES = {t[0]: t for t in TACTICS}
GENERIC = suite.GENERIC_RULES
STATE_LABELS = {'completed': 'Hoàn tất', 'failed': 'Lỗi', 'error': 'Lỗi', 'stopped': 'Đã dừng', 'blocked': 'Bị chặn',
                'ready': 'Sẵn sàng', 'not_run': 'Không chạy', 'sent': 'Đã gửi', 'running': 'Đang chạy'}
REASON_TEXT = {
    'process_telemetry_observed_without_detection_rule': 'Máy ghi nhận tiến trình nhưng không rule nào phát cảnh báo.',
    'missing_web_telemetry_in_window': 'Log web chưa về Wazuh trong cửa sổ thời gian của bước.',
}
MAX_BYTES = 8_000_000
VN = timezone(timedelta(hours=7))   # every time filter and every displayed time is UTC+7
QUICK = (('all', 'Tất cả'), ('today', 'Hôm nay'), ('24h', '24 giờ qua'), ('7d', '7 ngày qua'), ('30d', '30 ngày qua'))
INPUT_FORMAT = '%Y-%m-%dT%H:%M'
NAME = re.compile(r'^name\s*:\s*(.+)$', re.M)


def clean(value, limit=120):
    return ''.join(ch for ch in str(value or '') if ch.isprintable())[:limit]


def plan_name(root, job):
    if not isinstance(job, str) or not suite.ID.fullmatch(job):
        return ''
    path = root / 'scenario_outputs' / job / 'scenario_plan.yml'
    try:
        if path.is_symlink() or path.stat().st_size > 2_000_000:
            return ''
        match = NAME.search(path.read_text(encoding='utf-8', errors='replace')[:20000])
    except OSError:
        return ''
    return clean(match[1].strip().strip('\'"')) if match else ''


def read_run(root, eid, run, steps):
    try:
        report_path = root / 'telemetry_reports' / eid / 'report.json'
        report = suite.read(report_path)[0] if report_path.stat().st_size <= MAX_BYTES else None
        if report and report.get('execution_id') != eid:
            report = None
    except (OSError, ValueError):
        report = None
    docs, rows, verdicts = {}, {}, {}
    agent = window = ''
    try:
        docs, rows, verdicts, agent, window = read_report(report)
    except (AttributeError, TypeError, ValueError, KeyError):
        docs, rows, verdicts, agent, window = {}, {}, {}, '', ''
    return finish_run(root, eid, run, steps, docs, rows, verdicts, agent, window)


def read_report(report):
    docs, rows, verdicts = {}, {}, {}
    agent = window = ''
    if report:
        for e in (report.get('evidence') or [])[:2000]:
            if (isinstance(e, dict) and suite.token(e.get('document_id')) and not e.get('test_marker')
                    and str(e.get('index', '')).startswith('wazuh-alerts-') and e['document_id'] not in docs):
                docs[e['document_id']] = {'rule_id': str((e.get('rule') or {}).get('id') or '')[:12],
                                          'timestamp': clean(e.get('timestamp'), 40), 'index': clean(e.get('index'), 48)}
        tracking = report.get('behavior_tracking') or {}
        for row in tracking.get('rows') or []:
            if isinstance(row, dict) and type(row.get('index')) is int:
                rows[row['index']] = row
        for row in (tracking.get('evaluation') or {}).get('rows') or []:
            if isinstance(row, dict) and type(row.get('index')) is int:
                verdicts[row['index']] = row
        col = report.get('collection') if isinstance(report.get('collection'), dict) else {}
        att = ((col.get('identity_attestation') or {}).get('agent')) or {}
        agent = clean(att.get('name'), 40)
        win = col.get('window') or {}
        window = [clean(win.get('start'), 40), clean(win.get('end'), 40)]
    return docs, rows, verdicts, agent, window


def finish_run(root, eid, run, steps, docs, rows, verdicts, agent, window):
    out_steps = []
    for s in steps[:80]:
        row = rows.get(s['index'], {})
        verdict = verdicts.get(s['index'], {})
        status = verdict.get('status')
        alerts = []
        for ref in [r for r in (row.get('evidence') or [])[:12] if isinstance(r, dict)]:
            doc = docs.get(ref.get('document_id'), {})
            rule = str(ref.get('rule_id') or doc.get('rule_id') or '')[:12]
            alerts.append({'rule_id': rule, 'timestamp': doc.get('timestamp', ''), 'generic': rule in GENERIC})
        out_steps.append({
            'index': s['index'], 'name': clean(s.get('name')), 'state': clean(s.get('state'), 16),
            'finished_at': clean(s.get('finished_at') or s.get('collected_at'), 40), 'role': clean(row.get('role'), 16),
            'techniques': sorted({t for t in (row.get('techniques') or []) if isinstance(t, str) and suite.TECH.fullmatch(t) and t != 'T0000'}),
            'verdict': 'det' if status == suite.DETECTED else 'miss' if status == suite.ABSENT else 'ran' if verdict else None,
            'reason': clean(verdict.get('reason'), 80), 'alerts': alerts})
    when = suite.instant(run.get('confirmed_at') or run.get('created_at'))
    return {'id': eid, 'name': clean(run.get('scenario_name')) or plan_name(root, run.get('scenario_job_id')) or 'Phiên kiểm thử',
            'time': when.isoformat() if when else '', 'state': clean(run.get('state'), 16), 'steps': out_steps,
            'agent': agent, 'window': window, 'docs': sorted([d, v['rule_id']] for d, v in docs.items())}


def rule_info(root, ids):
    try:
        from .report_insights import read_inventory
        rules = read_inventory(root).get('rules') or []
    except (ImportError, OSError, ValueError, TypeError, KeyError, AttributeError):
        return {}
    return {str(r['id']): {'description': clean(r.get('description'), 140), 'level': r.get('level'),
                           'mitre': sorted({clean(m, 16) for m in (r.get('mitre_ids') or []) if isinstance(m, str)})[:8]}
            for r in rules if isinstance(r, dict) and str(r.get('id')) in ids}


def portfolio(root):
    """Every saved execution, with sanitised per-step facts."""
    root = Path(root)
    runs = []
    for path in sorted((root / 'executions').glob('*/execution_result.json')):
        eid = path.parent.name
        if not suite.ID.fullmatch(eid):
            continue
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            run, _ = suite.read(path)
            steps = [s for s in run.get('steps') or [] if isinstance(s, dict) and type(s.get('index')) is int]
            if run.get('id') != eid:
                continue
            runs.append(read_run(root, eid, run, steps))
        except (OSError, ValueError, TypeError, AttributeError, KeyError):
            continue
    runs.sort(key=lambda r: (r['time'], r['id']), reverse=True)
    fired = {rule for r in runs for _, rule in r['docs'] if rule} | {a['rule_id'] for r in runs for s in r['steps'] for a in s['alerts'] if a['rule_id']}
    return {'runs': runs, 'rule_info': rule_info(root, fired)}


def trend(data):
    """Score per calendar day (UTC+7) and cumulative up to the end of that day, from saved runs only."""
    runs = data.get('portfolio', {}).get('runs', [])
    days = sorted({suite.instant(r['time']).astimezone(VN).date() for r in runs if suite.instant(r['time'])})
    out = []
    for d in days:
        start = datetime(d.year, d.month, d.day, tzinfo=VN)
        end = start + timedelta(days=1)
        one = model(data, {'start': start, 'end': end, 'active': True}, light=True)
        upto = model(data, {'start': None, 'end': end, 'active': True}, light=True)
        if not one['overall']:
            continue
        out.append({'day': d.isoformat(), 'start': start, 'end': end, 'runs': one['totals']['runs'], 'steps': one['totals']['steps'],
                    'score': one['overall']['score'], 'grade': one['overall']['grade'],
                    'cum_score': upto['overall']['score'] if upto['overall'] else None,
                    'cum_grade': upto['overall']['grade'] if upto['overall'] else None, 'cum_steps': upto['totals']['steps']})
    return out


def tactic_of(tech):
    return TECH_TACTIC.get(tech, 'OTHER')


TIERS = ('det', 'spec', 'seen', 'none')
TIER_LABELS = {'det': 'Khớp kỹ thuật ATT&CK', 'spec': 'Có cảnh báo gắn ATT&CK', 'seen': 'Chỉ có cảnh báo chung', 'none': 'Không thấy cảnh báo'}
EXCLUDED_ROLES = ('setup', 'cleanup', '')


def base_id(technique):
    return technique.split('.')[0]


def step_tier(step, info):
    """Highest evidence tier of one executed step, from saved alerts and verdicts only."""
    if step['verdict'] == 'miss':
        return 'none'
    if step['verdict'] == 'det':
        return 'det'
    rules = {a['rule_id'] for a in step['alerts'] if a['rule_id']}
    specific = [rule for rule in rules if rule not in GENERIC]
    wanted = {base_id(t) for t in step['techniques']}
    if any(wanted & {base_id(m) for m in info.get(rule, {}).get('mitre', [])} for rule in specific):
        return 'det'
    if any(info.get(rule, {}).get('mitre') for rule in specific):
        return 'spec'
    return 'seen' if rules else 'none'


WEIGHTS = (('visibility', 'Ghi nhận', 0.25), ('detection', 'Phát hiện đúng hành vi', 0.40),
           ('coverage', 'Độ phủ ATT&CK', 0.20), ('quality', 'Chất lượng cảnh báo', 0.15))
GRADE_CUTS = (40, 70)
DETECTION_FLOOR, DETECTION_GOOD, VISIBILITY_GOOD = 20, 60, 90


def overall(tiers, tested_tactics, rules):
    """One grade for the whole SOC from four weighted pillars; weights and cut-offs are the project's own model."""
    n = sum(tiers.values())
    if not n:
        return None
    total_alerts = sum(rules.values())
    generic = sum(c for rid, c in rules.items() if rid in GENERIC)
    values = {
        'visibility': 100 * (tiers['det'] + tiers['spec'] + tiers['seen']) / n,
        'detection': 100 * (tiers['det'] + 0.5 * tiers['spec']) / n,
        'coverage': 100 * tested_tactics / len([t for t in TACTICS if t[0] != 'OTHER']),
        'quality': 100 - (100 * generic / total_alerts if total_alerts else 0)}
    pillars = [{'key': k, 'label': label, 'weight': w, 'value': values[k], 'points': values[k] * w} for k, label, w in WEIGHTS]
    score = sum(p['points'] for p in pillars)
    grade = 'Kém' if score < GRADE_CUTS[0] else 'Trung bình' if score < GRADE_CUTS[1] else 'Tốt'
    notes = []
    if values['detection'] < DETECTION_FLOOR and grade != 'Kém':
        grade = 'Kém'
        notes.append(f'Hạ xuống Kém vì Phát hiện dưới {DETECTION_FLOOR}%.')
    if grade == 'Tốt' and (values['detection'] < DETECTION_GOOD or values['visibility'] < VISIBILITY_GOOD):
        grade = 'Trung bình'
        notes.append(f'Chưa đạt Tốt vì cần Phát hiện từ {DETECTION_GOOD}% và Ghi nhận từ {VISIBILITY_GOOD}%.')
    todo = []
    if values['detection'] < DETECTION_FLOOR:
        need = max(0, (DETECTION_FLOOR / 100 * n) - (tiers['det'] + 0.5 * tiers['spec']))
        todo.append(f'Nâng Phát hiện từ {values["detection"]:.0f}% lên {DETECTION_FLOOR}%: cần thêm khoảng {need:.0f} bước khớp kỹ thuật ATT&CK.')
    elif grade == 'Kém':
        todo.append(f'Nâng điểm tổng từ {score:.0f} lên {GRADE_CUTS[0]} để đạt Trung bình.')
    elif grade == 'Trung bình':
        if values['detection'] < DETECTION_GOOD:
            todo.append(f'Nâng Phát hiện từ {values["detection"]:.0f}% lên {DETECTION_GOOD}%.')
        if values['visibility'] < VISIBILITY_GOOD:
            todo.append(f'Nâng Ghi nhận từ {values["visibility"]:.0f}% lên {VISIBILITY_GOOD}%.')
        if score < GRADE_CUTS[1]:
            todo.append(f'Nâng điểm tổng từ {score:.0f} lên {GRADE_CUTS[1]}.')
    return {'score': round(score), 'grade': grade, 'pillars': pillars, 'notes': notes, 'todo': todo, 'steps': n}


def parse_window(query, now=None):
    """Time filter in Wazuh style: a quick range or an absolute from/to, all in UTC+7. Never raises."""
    query = query or {}
    now = (now or datetime.now(timezone.utc)).astimezone(VN)
    quick = query.get('range', '')
    start = end = None
    error = ''
    if quick == 'today':
        start, end = now.replace(hour=0, minute=0, second=0, microsecond=0), now
    elif quick in ('24h', '7d', '30d'):
        start, end = now - {'24h': timedelta(hours=24), '7d': timedelta(days=7), '30d': timedelta(days=30)}[quick], now
    elif query.get('from') or query.get('to'):
        quick = ''
        try:
            if query.get('from'):
                start = datetime.strptime(query['from'], INPUT_FORMAT).replace(tzinfo=VN)
            if query.get('to'):
                end = datetime.strptime(query['to'], INPUT_FORMAT).replace(tzinfo=VN) + timedelta(minutes=1)
            if start and end and end <= start:
                start = end = None
                error = 'Mốc kết thúc phải sau mốc bắt đầu; đang hiển thị toàn bộ.'
        except ValueError:
            start = end = None
            error = 'Mốc thời gian không hợp lệ; đang hiển thị toàn bộ.'
    else:
        quick = 'all'
    if quick not in ('today', '24h', '7d', '30d') and not (start or end):
        quick = 'all'
    return {'start': start, 'end': end, 'quick': quick, 'error': error, 'active': bool(start or end)}


def in_window(value, window):
    when = suite.instant(value or '')
    if when is None:
        return False
    return (not window['start'] or when >= window['start']) and (not window['end'] or when < window['end'])


def model(data, window=None, light=False):
    """Presentation model: every run with step-level evidence, judged step by step.

    `window` keeps only runs that started inside it; the score is recomputed from those runs alone.
    `light` skips the recommendation engine (used for the per-day trend).
    """
    all_runs = data.get('portfolio', {}).get('runs', [])
    saved = len(all_runs)
    if window and window['active']:
        all_runs = [r for r in all_runs if in_window(r['time'], window)]
    info = data.get('portfolio', {}).get('rule_info', {})
    runs, dropped = [], Counter()
    for r in all_runs:
        done = [s for s in r['steps'] if s['state'] == 'completed']
        scored = [s for s in done if s['role'] not in EXCLUDED_ROLES]
        if not done:
            dropped['no_step'] += 1
        elif not scored:
            dropped['no_evidence'] += 1
        else:
            runs.append(r)
    docs = {}
    techs, stage_steps = {}, {}
    tiers = Counter()
    scored_steps = []
    for r in runs:
        r['done'] = sum(s['state'] == 'completed' for s in r['steps'])
        r['alerts'] = sum(len(s['alerts']) for s in r['steps'] if s['state'] == 'completed' and s['role'] not in EXCLUDED_ROLES)
        r['counts'] = Counter()
        for doc, rule in r['docs']:
            docs[doc] = rule
        for s in r['steps']:
            s['tier'] = None
            if s['state'] != 'completed' or s['role'] in EXCLUDED_ROLES:
                continue
            s['tier'] = step_tier(s, info)
            r['counts'][s['tier']] += 1
            tiers[s['tier']] += 1
            scored_steps.append((r, s))
            for tactic in {tactic_of(t) for t in s['techniques']} - {None}:
                stage_steps.setdefault(tactic, {})[(r['id'], s['index'])] = s['tier']
            for t in s['techniques']:
                item = techs.setdefault(t, {'id': t, 'runs': set(), 'steps': 0, 'tiers': Counter(), 'names': Counter(),
                                            'rules': Counter(), 'tactic': tactic_of(t)})
                item['runs'].add(r['id'])
                item['steps'] += 1
                item['tiers'][s['tier']] += 1
                item['names'][s['name']] += 1
                item['rules'].update(a['rule_id'] for a in s['alerts'] if a['rule_id'])
        r['techniques'] = sorted({t for s in r['steps'] if s['tier'] for t in s['techniques']})
    rules = Counter(rule for rule in docs.values() if rule)
    for t in techs.values():
        t['cat'] = next((k for k in TIERS if t['tiers'][k]), 'none')
    stages = []
    for tid, name, vn in TACTICS:
        mine = [t for t in techs.values() if t['tactic'] == tid]
        if mine:
            counts = Counter(stage_steps[tid].values())
            stages.append({'id': tid, 'name': name, 'vn': vn, 'techniques': len(mine), 'steps': len(stage_steps[tid]),
                           'counts': {k: counts[k] for k in TIERS}})
    n = sum(tiers.values())
    pct = lambda k: round(100 * k / n) if n else 0
    seen_any, mapped, matched = tiers['det'] + tiers['spec'] + tiers['seen'], tiers['det'] + tiers['spec'], tiers['det']
    times = sorted(r['time'] for r in runs if r['time'])
    gaps = [{'run': r['id'], 'scenario': r['name'], 'step': s['index'], 'name': s['name'], 'techniques': s['techniques'],
             'why': REASON_TEXT.get(s['reason'], 'Bộ đánh giá kết luận không có cảnh báo phù hợp với hành vi.' if s['alerts']
                                    else 'Không thấy cảnh báo nào trong cửa sổ thời gian của bước.')}
            for r, s in scored_steps if s['tier'] == 'none']
    return {
        'snapshot_id': data['snapshot_id'], 'version': data.get('version', ''), 'runs': runs, 'stages': stages, 'techs': techs,
        'window': window, 'totals': {'all_runs': saved, 'in_window': len(all_runs), 'runs': len(runs), 'dropped': sum(dropped.values()), 'dropped_no_step': dropped['no_step'],
                   'dropped_no_evidence': dropped['no_evidence'], 'steps': n, 'steps_done': sum(r['done'] for r in runs),
                   'techniques': len(techs), 'tactics': len(stages), 'alerts': len(docs), 'rules': len(rules),
                   'tiers': {k: tiers[k] for k in TIERS}, 'seen_pct': pct(seen_any), 'mapped_pct': pct(mapped), 'matched_pct': pct(matched),
                   'seen': seen_any, 'mapped': mapped, 'matched': matched,
                   'first': times[0] if times else '', 'last': times[-1] if times else ''},
        'rules': [{'id': rid, 'count': c, 'generic': rid in GENERIC, **info.get(rid, {})} for rid, c in rules.most_common(40)],
        'rule_text': {rid: info.get(rid, {}).get('description') or '—' for rid in rules},
        'overall': overall(tiers, len(stages) - sum(1 for st in stages if st['id'] == 'OTHER'), rules),
        'missed': gaps, 'scored_steps': scored_steps,
        **({} if light else recommendations(scored_steps, techs, gaps, rules, tiers, stages, info))}


DISCOVERY = ('T1007', 'T1016', 'T1018', 'T1033', 'T1049', 'T1057', 'T1082', 'T1083', 'T1087', 'T1135', 'T1518')
GUIDE = (
    (('T1059',), 'PowerShell Script Block Logging (event 4104) và Sysmon event 1 (dòng lệnh)', 'rule phát hiện dòng lệnh PowerShell/cmd bất thường'),
    (('T1047',), 'Sysmon event 1 (wmic, WmiPrvSE)', 'rule thực thi lệnh qua WMI'),
    (('T1053',), 'Windows event 4698 (tạo tác vụ định kỳ) hoặc Sysmon event 1', 'rule tạo Scheduled Task'),
    (('T1543',), 'Windows event 7045 / 4697 (cài dịch vụ)', 'rule tạo hoặc sửa dịch vụ'),
    (('T1547', 'T1546', 'T1574', 'T1037', 'T1112'), 'Sysmon event 12/13 (thay đổi registry)', 'rule sửa khóa registry khởi động hoặc kích hoạt'),
    (('T1136',), 'Windows event 4720 (tạo tài khoản)', 'rule tạo tài khoản cục bộ'),
    (('T1078',), 'Windows event 4624/4625 (đăng nhập)', 'rule đăng nhập tài khoản hợp lệ bất thường'),
    (('T1110',), 'Windows event 4625 và log xác thực của ứng dụng web', 'rule nhiều lần đăng nhập thất bại'),
    (('T1190',), 'Apache access/error log của DVWA', 'rule tấn công ứng dụng web (SQLi, XSS)'),
    (('T1071', 'T1041', 'T1105'), 'Sysmon event 3 (kết nối mạng) hoặc giám sát lưu lượng', 'rule kết nối ra ngoài, beaconing, đưa dữ liệu ra'),
    (('T1565',), 'Giám sát toàn vẹn tệp (syscheck/FIM)', 'rule thay đổi tệp trong thư mục nhạy cảm'),
    (DISCOVERY, 'Sysmon event 1 (dòng lệnh tasklist, whoami, net, systeminfo…)', 'rule lệnh khám phá hệ thống'),
)


def guide(technique):
    base = base_id(technique)
    for prefixes, source, idea in GUIDE:
        if base in prefixes:
            return source, idea
    return 'Sysmon hoặc Windows Security log tương ứng', 'rule gắn mã ATT&CK cho kỹ thuật này'


def listing(items, limit=6, fmt=str):
    return ', '.join(fmt(i) for i in items[:limit]) + (' …' if len(items) > limit else '')


def recommendations(scored_steps, techs, gaps, rules, tiers, stages, info):
    """General findings plus one actionable row per technique that has no ATT&CK-matched evidence."""
    out = []
    n = sum(tiers.values()) or 1
    total_alerts = sum(rules.values()) or 1
    generic_alerts = sum(c for rid, c in rules.items() if rid in GENERIC)
    if gaps:
        ids = sorted({t for g in gaps for t in g['techniques']})
        out.append({'level': 'Cao', 'problem': f'{len(gaps)} bước đã thực thi nhưng không thấy cảnh báo',
                    'evidence': f'{round(100 * len(gaps) / n)}% số bước kiểm thử',
                    'action': 'Kiểm tra thu thập log (Sysmon, Wazuh agent) trên máy được thử và bổ sung rule cho các hành vi này.',
                    'scope': f'{len(ids)} kỹ thuật · ' + listing(ids)})
    process = [g for g in gaps if g['why'] == REASON_TEXT['process_telemetry_observed_without_detection_rule']]
    if process:
        out.append({'level': 'Cao', 'problem': 'Máy ghi nhận hành vi nhưng không rule nào phát cảnh báo',
                    'evidence': f'{len(process)} bước, bộ đánh giá đối chiếu được log tiến trình',
                    'action': 'Viết hoặc bật rule Wazuh cho hành vi này, sau đó chạy lại cùng kịch bản.',
                    'scope': listing(sorted({t for g in process for t in g['techniques']}))})
    web = [s for _, s in scored_steps if s['reason'] == 'missing_web_telemetry_in_window']
    if web:
        out.append({'level': 'Cao', 'problem': 'Log web của DVWA chưa về Wazuh trong cửa sổ thời gian của bước',
                    'evidence': f'{len(web)} bước thuộc kịch bản web',
                    'action': 'Kiểm tra việc thu thập access/error log Apache trên endpoint và độ trễ đưa log vào Wazuh.',
                    'scope': listing(sorted({t for s in web for t in s['techniques']}))})
    seen_only = tiers['seen']
    if seen_only:
        out.append({'level': 'Cao', 'problem': f'{seen_only} bước ({round(100 * seen_only / n)}%) chỉ có cảnh báo chung',
                    'evidence': 'Cảnh báo chung như "A process was created" không nêu được hành vi hay kỹ thuật tấn công',
                    'action': 'Viết rule gắn mã ATT&CK cho từng hành vi; xem bảng khuyến nghị theo kỹ thuật bên dưới.',
                    'scope': f'{sum(1 for t in techs.values() if t["cat"] == "seen")} kỹ thuật chưa có cảnh báo gắn ATT&CK'})
    if generic_alerts / total_alerts >= 0.3:
        top = [f'{rid} ({c})' for rid, c in rules.most_common() if rid in GENERIC]
        out.append({'level': 'Trung bình', 'problem': f'Ba rule chung chiếm {round(100 * generic_alerts / total_alerts)}% số cảnh báo',
                    'evidence': f'{generic_alerts:,}/{total_alerts:,} cảnh báo duy nhất: ' + ', '.join(top),
                    'action': 'Tinh chỉnh hoặc phân nhóm các rule này để cảnh báo hành vi thật không bị chìm; xác định phần nhiễu do chính agent kiểm thử tạo ra.',
                    'scope': 'Rule 67027, 91816, 92057'})
    spec = {}
    for _, s in scored_steps:
        if s['tier'] == 'spec':
            for a in s['alerts']:
                if a['rule_id'] not in GENERIC and info.get(a['rule_id'], {}).get('mitre'):
                    spec.setdefault(a['rule_id'], set()).update(s['techniques'])
    if spec:
        out.append({'level': 'Trung bình', 'problem': f'{tiers["spec"]} bước có cảnh báo gắn ATT&CK nhưng mã không trùng kỹ thuật được thử',
                    'evidence': 'Rule: ' + listing(sorted(spec), 5, lambda r: f'{r} → {"/".join(info[r]["mitre"][:2])}'),
                    'action': 'Rà soát ánh xạ ATT&CK của các rule này so với hành vi thực tế, hoặc bổ sung rule gắn đúng kỹ thuật.',
                    'scope': 'Kỹ thuật được thử: ' + listing(sorted({t for v in spec.values() for t in v}))})
    tested = {st['id'] for st in stages}
    untested = [t[1] for t in TACTICS if t[0] not in tested and t[0] != 'OTHER']
    if untested:
        out.append({'level': 'Thấp', 'problem': f'{len(untested)} giai đoạn ATT&CK chưa được kiểm thử',
                    'evidence': f'Đã thử {len(tested)} giai đoạn',
                    'action': 'Mở rộng bộ kiểm thử sang các giai đoạn còn lại để đánh giá đủ chuỗi tấn công.',
                    'scope': listing(untested, 8)})
    single = sorted(t['id'] for t in techs.values() if t['steps'] == 1)
    if single:
        out.append({'level': 'Thấp', 'problem': f'{len(single)} kỹ thuật mới chỉ được thử một lần',
                    'evidence': 'Một lần thử chưa đủ để kết luận SOC phát hiện ổn định',
                    'action': 'Chạy lặp các kịch bản này để kết quả đủ tin cậy.', 'scope': listing(single, 8)})
    order = {'det': 4, 'spec': 3, 'seen': 2, 'none': 1}
    rows = []
    for t in sorted(techs.values(), key=lambda t: (-t['steps'], t['id'])):
        if t['tiers']['det']:
            continue
        source, idea = guide(t['id'])
        rows.append({'technique': t['id'], 'steps': t['steps'], 'names': [n for n, _ in t['names'].most_common(2)],
                     'cat': t['cat'], 'rules': [r for r, _ in t['rules'].most_common(3)], 'source': source, 'idea': idea,
                     'level': 'Cao' if t['cat'] == 'none' else 'Trung bình' if t['cat'] == 'seen' else 'Thấp'})
    rows.sort(key=lambda r: (order[r['cat']], -r['steps']))
    return {'recs': out, 'tech_recs': rows}
