"""Conservative correlation and step-level observation; no LLM or network calls."""
import copy
import re
from datetime import datetime, timedelta

from .detection_criteria import evaluate


def guid(value):
    value = str(value or '').strip('{}').lower()
    return value if re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', value) and value != '00000000-0000-0000-0000-000000000000' else None


def when(value):
    try:
        result = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return result if result.tzinfo else None
    except (ValueError, TypeError, AttributeError):
        return None


def refine(events, record, state):
    """One-hop GUID linkage only from original unique anchors; never bootstrap inferred anchors."""
    result = copy.deepcopy(events)
    if not (state.get('identity_policy') or {}).get('verified') or record.get('_overlapping_execution') or state.get('overlapping_execution'):
        return result
    identity = state.get('identity') or {}
    steps = {s['index']: s for s in (record.get('steps') or [])}
    anchors = {}
    def pid(v):
        try: return int(str(v), 16 if str(v).lower().startswith('0x') else 10)
        except (TypeError, ValueError): return None
    def eligible(e):
        a = e.get('agent') or {}
        return (not e.get('test_marker') and a.get('ip') == (record.get('target') or {}).get('ip')
                and bool(a.get('id')) and (not identity.get('id') or a['id'] == identity['id'])
                and not (e.get('correlation') or {}).get('explicit_conflict'))
    for e in events:
        c = e.get('correlation') or {}
        g = guid((e.get('process') or {}).get('processGuid'))
        # Only process-create events can anchor a GUID to CALDERA's process identity.
        if not eligible(e) or c.get('ambiguous') is not False or c.get('step_index') not in steps or not g:
            continue
        if (e.get('source') or {}).get('event_id') != '1' or c.get('method') not in ('process_id_and_dispatch_interval', 'explicit_execution_id'):
            continue
        if c.get('method') == 'process_id_and_dispatch_interval' and (pid((e.get('process') or {}).get('processId')) is None or pid((e.get('process') or {}).get('processId')) != pid(steps[c['step_index']].get('process_id'))):
            continue
        anchors.setdefault((e['agent']['id'], g), []).append(e)
    for e in result:
        c = e.get('correlation') or {}
        if not eligible(e) or c.get('ambiguous') is not True or c.get('method') not in ('host_time_candidate', 'guid_candidate') or c.get('explicit_conflict') is not False:
            continue
        t = when(e.get('source_timestamp') or e.get('timestamp'))
        if not t:
            continue
        matches = []
        process = e.get('process') or {}
        for field, relation in [('processGuid','same_process_guid'),('parentProcessGuid','child_process_guid')]:
            g = guid(process.get(field))
            if not g:
                continue
            linked = anchors.get((e['agent']['id'], g), [])
            # Never choose one step when the same GUID was already assigned to several.
            if len({a['correlation']['step_index'] for a in linked}) != 1:
                continue
            for anchor in linked:
                index = anchor['correlation']['step_index']; row = steps[index]
                start, end = when(row.get('collected_at')), when(row.get('finished_at'))
                anchor_time = when(anchor.get('source_timestamp') or anchor.get('timestamp'))
                if start and end and anchor_time and start-timedelta(seconds=5) <= t <= end+timedelta(seconds=5) and t >= anchor_time-timedelta(seconds=5):
                    matches.append((index, relation, anchor))
        # PowerShell provider records often carry the emitter PID in System rather
        # than EventData. Require a process-create anchor; never use PID/time alone.
        if not matches and (e.get('source') or {}).get('channel') == 'Microsoft-Windows-PowerShell/Operational':
            emitter = str(process.get('systemProcessId') or '')
            if re.fullmatch(r'[1-9][0-9]*', emitter):
                pool = [a for group in anchors.values() for a in group if a['agent']['id'] == e['agent']['id'] and pid((a.get('process') or {}).get('processId')) == pid(emitter)]
                # PID reuse or competing anchors must remain unresolved.
                if len({guid((a.get('process') or {}).get('processGuid')) for a in pool}) == 1:
                    for anchor in pool:
                        index = anchor['correlation']['step_index']; row = steps[index]
                        start, end, at = when(row.get('collected_at')), when(row.get('finished_at')), when(anchor.get('source_timestamp') or anchor.get('timestamp'))
                        if start and end and at and at <= t <= end and start <= t:
                            matches.append((index, 'powershell_emitter_pid_with_process_create_anchor', anchor))
        indices = sorted({m[0] for m in matches})
        if len(indices) == 1:
            index, relation, anchor = next((m for m in matches if m[1]=='same_process_guid'), matches[0])
            e['correlation'] = {'method':relation,'matched_fields':['agent.id','agent.ip',relation,'step_dispatch_interval'],
                'confidence':'high' if relation=='same_process_guid' else 'medium','ambiguous':False,'explicit_conflict':False,'step_index':index,
                'anchor':{'index':anchor['index'],'document_id':anchor['document_id']},
                'reason':'Same process identity and bounded step interval; association only, not technique detection.',
                'version':'guid_one_hop_v1'}
        elif len(indices)>1:
            e['correlation'].update(candidate_steps=indices, reason='Several steps match; no automatic assignment.')
    return result


def summarize(report, *, fixture_criteria=None):
    """Summarize correlated steps. Fixture verdicts live only in evaluation, not legacy fields."""
    rows = []
    events = report.get('evidence') or []
    trusted = ((report.get('collection') or {}).get('identity_policy') or {}).get('verified') is True
    behavior = {s['index']:s for s in ((report.get('behavior_verification') or {}).get('steps') or [])}
    actual = {s['index']:s for s in (report.get('steps') or [])}
    for expected in ((report.get('expected_reality') or {}).get('steps') or []):
        index = expected['index']; step = actual.get(index) or {}
        linked = [e for e in events if trusted and not e.get('test_marker') and (e.get('correlation') or {}).get('ambiguous') is False
                  and (e.get('correlation') or {}).get('step_index') == index and (e.get('source') or {}).get('component') not in ('execution','scenario','survey')]
        unique = {(e.get('index'),e.get('document_id')):e for e in linked}
        alerts = [e for e in unique.values() if str(e.get('index') or '').startswith('wazuh-alerts-') and (e.get('rule') or {}).get('id')]
        tags = sorted({tag for e in alerts for tag in ((e.get('rule') or {}).get('mitre_ids') or [])})
        exp_meta = expected.get('expected') or {}
        techniques = exp_meta.get('technique_ids') or []
        source_meta = exp_meta.get('source') or step.get('source_provenance') or {}
        if isinstance(source_meta, list):
            source_meta = source_meta[0] if source_meta and isinstance(source_meta[0], dict) else {}
        source_revision = source_meta.get('revision') if isinstance(source_meta, dict) else None
        refs = [{'index':e.get('index'),'document_id':e.get('document_id'),'rule_id':(e.get('rule') or {}).get('id'),
                 'method':(e.get('correlation') or {}).get('method'),'anchor':(e.get('correlation') or {}).get('anchor')} for e in unique.values()]
        status = (behavior.get(index) or {}).get('status','unknown')
        signals = set()
        for e in unique.values():
            src = e.get('source') or {}
            channel, eid = str(src.get('channel') or ''), str(src.get('event_id') or '')
            if ('Sysmon' in channel and eid == '1') or (channel == 'Security' and eid == '4688'):
                signals.add('Khởi chạy tiến trình')
            elif 'PowerShell' in channel:
                signals.add('Hoạt động PowerShell')
            elif 'Sysmon' in channel and eid == '3':
                signals.add('Kết nối mạng')
            elif 'Sysmon' in channel and eid in ('11','23','26'):
                signals.add('Thao tác file')
            elif src.get('location'):
                signals.add('Bản ghi từ '+str(src['location']))
        rows.append({'step_id':expected.get('step_id'),'index':index,'name':step.get('name') or 'Bước '+str(index),
            'observed_signals':sorted(signals),
            'ability_id':exp_meta.get('ability_id'), 'source_revision':source_revision,
            'techniques':techniques,'link_id':step.get('link_id'),'started_at':step.get('started_at'),'finished_at':step.get('finished_at'),
            'command_success':expected.get('command_success') is True,'command_status':expected.get('command_status'),
            'behavior_status':status,'log_observed':bool(unique),'linked_documents':len(unique),'linked_alerts':len(alerts),
            'rule_ids':sorted({e['rule']['id'] for e in alerts}),'matching_tags':sorted(set(tags)&set(techniques)),
            'detection_status':'not_evaluable','detection_reason':'no_reviewed_criteria',
            'evidence':refs})
    mapping = mapping_summary(rows, report)
    evaluation = evaluate(rows, report, fixture_criteria=fixture_criteria)
    traces = {t['index']: t for t in evaluation.get('rows', [])}
    is_fixture = (report.get('collection') or {}).get('fixture') is True or fixture_criteria is not None
    for r in rows:
        t = traces.get(r['index'])
        if not is_fixture and t:
            r['detection_status'] = t['status']
            r['detection_reason'] = t['reason']
            r['criterion'] = t.get('criterion')
        elif not is_fixture and r['role'] in ('setup', 'cleanup'):
            r['detection_status'] = 'not_applicable'
            r['detection_reason'] = 'support_step'
        r['source_version'] = r.get('source_revision')
        r['command_result'] = r.get('command_status')
        r['behavior_result'] = r.get('behavior_status')
        r['observation_result'] = r.get('observation_label')
        r['detection_outcome'] = (t or {}).get('status') or r['detection_status']
        r['reason_codes'] = [((t or {}).get('reason') or r['detection_reason'])]
        r['criterion_version'] = ((t or {}).get('criterion') or {}).get('version')
        r['evidence_refs'] = (t or {}).get('evidence') or r['evidence']
    det_eval = evaluation['evaluated'] if not is_fixture else 0
    return {'mapping':mapping, 'evaluation':evaluation,
        'schema_version':'step_observation_v2','unit':'plan_step',
        'definition':'Mỗi bước kế hoạch được đếm một lần; một bước có thể chứa nhiều hành vi hoặc chỉ setup/cleanup. Không phải số kỹ thuật ATT&CK độc lập.',
        'counts':{'planned':len(rows),'command_completed':sum(r['command_success'] for r in rows),
            'endpoint_reported':sum(r['behavior_status']=='endpoint_reported' for r in rows),
            'independently_corroborated':sum(r['behavior_status']=='corroborated' for r in rows),
            'log_observed':sum(r['log_observed'] for r in rows),'alert_associated':sum(r['linked_alerts']>0 for r in rows),
            'detection_evaluable':det_eval,
            'detected':evaluation['distribution']['detected'] if det_eval else None,
            'detection_unknown':sum(1 for r in rows if r['detection_status'] in ('not_evaluable', 'unknown'))},
        'rows':rows,'limitations':['Log liên quan chứng minh khả năng quan sát hoạt động, chưa chứng minh SOC phát hiện đúng kỹ thuật.',
            'Chưa thấy log trong chế độ alerts_only không có nghĩa không có log hoặc SOC bỏ sót.',
            'Số bước đã có log và đã hoàn tất lệnh là các tập có thể giao nhau, không cộng lại thành tổng.']}


def mapping_summary(rows, report):
    """Presentation metrics; unique documents, explicit support roles, no detection inference."""
    support = {'lab-dir-create-000000000004':'setup',
               'lab-files-hash-000000000005':'setup',
               'dvwa-login-page-000000000008':'setup',
               'dvwa-login-post-000000000009':'setup',
               'dvwa-security-low-000000000010':'setup',
               'sqli-baseline-000000000011':'setup',
               'exfil-prep-000000000022':'setup',
               'file-lifecycle-1':'setup','file-lifecycle-6':'cleanup',
               'scoped-cleanup-000000000003':'cleanup'}
    from engine.runtime_fixed_cases import CASE_CHAINS
    test_ids = set(a for chain in CASE_CHAINS.values() for a in chain) - set(support)
    test_ids.update('file-lifecycle-'+str(i) for i in range(2,6))
    all_alerts = set(); all_docs = set(); all_rules = set()
    for row in rows:
        aid = row.get('ability_id')
        row['role'] = support.get(aid, 'test' if aid in test_ids else 'unclassified')
        row['role_source'] = 'demo_ability_registry_v1' if aid in support or aid in test_ids else None
        refs = [e for e in row['evidence'] if e.get('index') and e.get('document_id')]
        docs = {(e['index'], e['document_id']) for e in refs}
        alerts = {(e['index'], e['document_id']) for e in refs if e['index'].startswith('wazuh-alerts-') and e.get('rule_id')}
        archives = {(e['index'], e['document_id']) for e in refs if e['index'].startswith('wazuh-archives-')}
        row['archive_documents'] = len(archives) if report.get('collection',{}).get('mode') == 'alerts_and_archives' else None
        all_docs.update(docs); all_alerts.update(alerts); all_rules.update(row['rule_ids'])
        row['observation_label'] = ('Có cảnh báo liên kết' if alerts else 'Có bản ghi liên kết' if docs else 'Chờ đối chiếu')
    tests = [x for x in rows if x['role']=='test']
    completed = [x for x in tests if x['command_success']]
    observed = sum(x['log_observed'] for x in completed)
    alerted = sum(x['linked_alerts']>0 for x in completed)
    test_alerts = {(e['index'],e['document_id']) for x in tests for e in x['evidence'] if str(e.get('index','')).startswith('wazuh-alerts-') and e.get('document_id') and e.get('rule_id')}
    test_rules = {rid for x in tests for rid in x['rule_ids']}
    return {'version':'behavior_mapping_v1','test_steps':len(tests),
            'test_unique_alerts':len(test_alerts),'test_unique_rules':len(test_rules),
            'support_steps':sum(x['role'] in ('setup','cleanup') for x in rows),
            'unclassified_steps':sum(x['role']=='unclassified' for x in rows),
            'completed_test_steps':len(completed), 'observed_test_steps':observed,
            'alerted_test_steps':alerted, 'observation_percent':round(100*observed/len(completed),1) if completed else None,
            'alert_association_percent':round(100*alerted/len(completed),1) if completed else None,
            'unique_linked_documents':len(all_docs),'unique_linked_alerts':len(all_alerts),
            'unique_triggered_rules':len(all_rules),
            'unit':'test_plan_step', 'detection_percent':None,
            'note':'Một bước kiểm thử có thể gồm nhiều thao tác. Tỷ lệ liên kết bằng chứng không phải tỷ lệ phát hiện kỹ thuật; bước chưa phân loại không vào mẫu số.'}
