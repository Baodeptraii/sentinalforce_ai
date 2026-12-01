"""Evidence-only presentation. Never treats rule tags or process creation as detection."""
import hashlib
import json
import re
import threading
from datetime import datetime, timezone

INVENTORY_LOCK = threading.Lock()


def inventory_path(root):
    return root / 'review' / 'rule_inventory.json'


def read_inventory(root):
    path = inventory_path(root)
    try:
        if path.is_symlink() or path.stat().st_size > 8_000_000:
            raise ValueError('Invalid inventory')
        return json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {'status': 'not_checked', 'rules': [], 'checked_at': None}


def refresh_inventory(root, config):
    from .wazuh_connector import Connector, ConnectorError
    from .runner import save
    if not INVENTORY_LOCK.acquire(blocking=False):
        raise ValueError('Đang đọc danh mục rule. Vui lòng đợi.')
    try:
        previous = read_inventory(root)
        if previous.get('checked_at'):
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(previous['checked_at'])).total_seconds()
            if age < 60:
                return previous
        result = {'status': 'partial', 'checked_at': datetime.now(timezone.utc).isoformat(),
                  'source': 'Wazuh API GET /rules', 'scope': 'current_manager_configuration',
                  'rules': [], 'total': None, 'error': None}
        try:
            client = Connector(config)
            client.token = client.request('api', '/security/user/authenticate?raw=true', raw=True)
            seen = set()
            for offset in range(0, 10000, 500):
                response = client.request('api', f'/rules?offset={offset}&limit=500&sort=id')
                data = response.get('data', {})
                if response.get('error') or data.get('total_failed_items'):
                    raise ConnectorError('rules_partial_response')
                rows = data.get('affected_items', [])
                result['total'] = data.get('total_affected_items')
                for row in rows:
                    ident = str(row.get('id', ''))
                    if not re.fullmatch(r'\d{1,10}', ident) or ident in seen:
                        continue
                    seen.add(ident)
                    mitre = row.get('mitre', [])
                    if isinstance(mitre, dict):
                        mitre = mitre.get('id', [])
                    if isinstance(mitre, str):
                        mitre = [mitre]
                    result['rules'].append({'id': ident, 'status': row.get('status', 'unknown'),
                        'description': str(row.get('description', ''))[:500],
                        'filename': str(row.get('filename', ''))[:180], 'level': row.get('level'),
                        'mitre_ids': [v for v in mitre if isinstance(v, str) and re.fullmatch(r'T\d{4}(?:\.\d{3})?', v)]})
                if isinstance(result['total'], int) and len(seen) == result['total']:
                    result['status'] = 'complete'
                    break
                if not rows:
                    break
        except ConnectorError as error:
            result['error'] = error.code
            result['status'] = 'partial' if result['rules'] else 'unavailable'
        result['sha256'] = hashlib.sha256(json.dumps(result['rules'], sort_keys=True).encode()).hexdigest()
        path = inventory_path(root)
        if path.is_symlink() or path.parent.is_symlink():
            raise ValueError('Invalid inventory path')
        path.parent.mkdir(parents=True, exist_ok=True)
        save(path, result)
        return result
    finally:
        INVENTORY_LOCK.release()


def build(report, inventory):
    events = report.get('evidence', [])
    rules = {str(r['id']): r for r in inventory.get('rules', [])}
    complete = inventory.get('status') == 'complete'
    trusted = report.get('collection', {}).get('identity_policy', {}).get('verified') is True
    observed = {}
    seen = set()
    for event in events:
        ident = str(event.get('rule', {}).get('id') or '')
        key = (event.get('index'), event.get('document_id'))
        if not ident or not str(key[0]).startswith('wazuh-alerts-') or key in seen:
            continue
        seen.add(key)
        row = observed.setdefault(ident, {'id': ident, 'description': event['rule'].get('description'),
            'count': 0, 'linked': 0, 'tags': set(), 'current_status': rules.get(ident, {}).get('status', 'not_in_snapshot' if complete else 'unknown')})
        row['count'] += 1
        if trusted and event.get('correlation', {}).get('ambiguous') is False and not event.get('test_marker'):
            row['linked'] += 1
        row['tags'].update(event['rule'].get('mitre_ids', []))
    for row in observed.values():
        row['tags'] = sorted(row['tags'])
    expected = report.get('expected_reality', {})
    gaps = []
    for step in expected.get('steps', []):
        exp = step.get('expected', {})
        ids = exp.get('technique_ids', [])
        candidates = [r for r in rules.values() if set(ids) & set(r.get('mitre_ids', []))]
        enabled = [r['id'] for r in candidates if r.get('status') == 'enabled']
        related = [e for e in events if trusted and e.get('correlation', {}).get('step_index') == step.get('index')
                   and e.get('correlation', {}).get('ambiguous') is False and not e.get('test_marker')]
        alert_ids = sorted({str(e['rule']['id']) for e in related if e.get('rule', {}).get('id') and str(e.get('index', '')).startswith('wazuh-alerts-')})
        tags = sorted({tag for e in related for tag in e.get('rule', {}).get('mitre_ids', [])})
        window_ids = sorted({r['id'] for r in observed.values() if set(ids) & set(r['tags'])})
        reasons = []
        if not step.get('command_success'):
            reasons.append('Lệnh chưa hoàn tất thành công; kiểm tra thực thi trước khi đánh giá SOC.')
        if not step.get('telemetry_matched'):
            reasons.append('Chưa có bằng chứng đúng nguồn log kỳ vọng; kiểm tra thu thập và parser.')
        if not ids:
            reasons.append('Kịch bản chưa có mapping MITRE để đối chiếu.')
        if not enabled:
            reasons.append('Không thấy rule bật có cùng tag MITRE trong snapshot đầy đủ; cần kiểm tra cả rule không gắn tag.' if complete
                           else 'Danh mục rule chưa đầy đủ; chưa xác định rule liên quan đang bật.')
        if window_ids and not (set(ids) & set(tags)):
            reasons.append('Rule ' + ', '.join(window_ids) + ' có tag trùng xuất hiện trong cửa sổ nhưng chưa liên kết được với bước này. Đối chiếu định danh tiến trình, thời điểm và nội dung log; không gán chỉ vì trùng tag.')
        elif enabled and not window_ids:
            reasons.append('Có rule bật cùng tag MITRE nhưng chưa thấy cảnh báo mang tag đó trong phạm vi thu thập. Cần kiểm tra điều kiện rule và nguồn log, chưa kết luận bỏ sót.')
        if not exp.get('alert', {}).get('rule_ids'):
            reasons.append('Chưa ghim rule và tiêu chí phát hiện riêng cho hành vi; cần mẫu hành vi và mẫu hợp lệ đã kiểm chứng.')
        gaps.append({'index': step.get('index'), 'techniques': ids, 'source': exp.get('source'),
                     'ability_id': exp.get('ability_id'), 'command_sha256': exp.get('command_sha256'),
                     'observed_rule_ids': alert_ids, 'observed_tags': tags,
                     'window_matching_rule_ids': window_ids,
                     'matching_tags': sorted(set(ids) & set(tags)), 'enabled_candidates': enabled,
                     'candidate_count': len(candidates), 'actions': reasons,
                     'conclusion': 'Chưa đủ cơ sở kết luận phát hiện kỹ thuật'})
    return {'schema_version': 'report_insights_v1', 'inventory': {k: inventory.get(k) for k in ('status', 'checked_at', 'total', 'sha256', 'error')},
            'inventory_scope': 'Cấu hình hiện tại; không chứng minh trạng thái rule tại thời điểm phiên lịch sử.',
            'rules': sorted(observed.values(), key=lambda r: (-r['linked'], -r['count'], r['id'])),
            'steps': gaps, 'missing_rule_claim': 'Không suy ra thiếu rule hoặc bỏ sót chỉ từ việc không thấy cảnh báo.',
            'mapping_method': 'Mapping kế hoạch lấy từ expected contract và nguồn ability; tags cảnh báo lấy từ Wazuh. Giao của hai tập chỉ là đối chiếu metadata, chưa xác minh ngữ nghĩa hành vi. Phần đối chiếu này chưa chứng nhận phiên bản ATT&CK hoặc trạng thái active/deprecated của từng ID.'}
