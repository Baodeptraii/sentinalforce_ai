"""Presentation and bounded, read-only run inventory for the SOC dashboard."""
import html
from collections import Counter
from datetime import timezone
from .soc_assessment import suite, case_name, case_explanation, LABELS, BEHAVIOR_LABELS, plain_action, sections


def run_inventory(root, cases):
    reviewed = {r['execution_id']: r for r in cases}
    rows, errors = [], 0
    for path in sorted((root / 'executions').glob('*/execution_result.json')):
        if not suite.ID.fullmatch(path.parent.name):
            continue
        try:
            if path.stat().st_size > 8_000_000:
                raise ValueError('Oversized journal')
            record, fingerprint = suite.read(path)
            if record.get('id') != path.parent.name:
                raise ValueError('Journal identity mismatch')
            steps = record.get('steps') or []
            started = any(suite.instant(s.get('collected_at')) for s in steps)
            date = suite.instant(record.get('confirmed_at') or record.get('created_at'))
            times = [suite.instant(s.get('collected_at')) for s in steps]
            date = date or next((t for t in times if t), None)
            reference = reviewed.get(path.parent.name)
            report = None
            try:
                report_path = root / 'telemetry_reports' / path.parent.name / 'report.json'
                if report_path.stat().st_size <= 8_000_000:
                    report, _ = suite.read(report_path)
                    if report.get('execution_id') != path.parent.name:
                        report = None
            except (OSError, ValueError):
                pass
            alerts = {(e.get('index'), e.get('document_id')) for e in (report or {}).get('evidence', [])
                      if isinstance(e, dict) and str(e.get('index', '')).startswith('wazuh-alerts-')
                      and suite.token(e.get('document_id')) and not e.get('test_marker')}
            rows.append({'execution_id': path.parent.name, 'name': case_name(reference) if reference else 'Lượt kiểm thử đã lưu',
                         'started': started, 'time': date.astimezone(timezone.utc).isoformat() if date else None,
                         'state': suite.token(record.get('state')) or 'unknown', 'steps': len(steps),
                         'completed_steps': sum(s.get('state') == 'completed' for s in steps),
                         'error_steps': sum(s.get('state') in ('failed', 'error') for s in steps),
                         'alerts': len(alerts) if report is not None else None,
                         'outcome': reference['outcome'] if reference else 'outside_suite',
                         'journal_sha256': fingerprint})
        except (OSError, ValueError, TypeError, AttributeError):
            errors += 1
    rows.sort(key=lambda r: (r['time'] or '', r['execution_id']), reverse=True)
    return {'rows': rows, 'journals': len(rows), 'started': sum(r['started'] for r in rows),
            'reports': sum(r['alerts'] is not None for r in rows), 'unreadable': errors}


def render(data):
    esc = lambda x: html.escape(str(x), quote=True)
    def table(heads, rows):
        return '<div class="table-scroll"><table><thead><tr>' + ''.join('<th>'+esc(x)+'</th>' for x in heads) + '</tr></thead><tbody>' + ''.join('<tr>'+''.join('<td>'+str(x)+'</td>' for x in row)+'</tr>' for row in rows) + '</tbody></table></div>'
    eligible = data['fully_detected_evaluable']['denominator']
    n = data['attempted']
    full = data['distribution']['fully_detected']
    pending = data['distribution'][suite.UNKNOWN]
    rate = f'{100*full/eligible:.0f}%' if eligible else 'Chờ xác minh'
    history = data.get('run_inventory', {'rows': [], 'journals': 0, 'started': 0, 'reports': 0, 'unreadable': 0})
    lookup = {r['execution_id']: r for r in history['rows']}
    headings = [s[0] for s in sections(data)]
    snapshot = data['snapshot_id']
    latency = data['latency']
    cards = [('Kịch bản đã kiểm thử', data['unique_scenarios'], f'{n} lượt trong bộ đánh giá'),
             ('Phát hiện đầy đủ', rate, f'{full}/{eligible} lượt đã xác minh' if eligible else f'{pending} lượt cần đối chiếu kết quả'),
             ('Hành vi bỏ sót đã xác nhận', sum(b['soc_verdict'] == suite.ABSENT for b in data['behaviors']), 'Chỉ đếm ca đủ bằng chứng để kết luận'),
             ('Thời gian phát hiện', f'{latency["median_seconds"]} giây' if latency['samples'] else 'Chờ đo', f'Trung vị · {latency["samples"]} mẫu hợp lệ'),
             ('Cảnh báo sai', 'Cần kiểm chứng', 'Cần phiên hoạt động bình thường có nhãn'),
             ('Phát hiện một phần', data['distribution']['partially_detected'], 'Lượt có cả hành vi được phát hiện và bị bỏ sót')]
    out = ['<!doctype html><html lang="vi"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Dashboard đánh giá SOC</title><link rel="stylesheet" href="/assessment.css"><body class="dashboard">',
           '<aside class="dash-sidebar"><a class="dash-brand" href="/">◈ SOC Console</a><p>ĐÁNH GIÁ PHÁT HIỆN</p><nav>' +
           ''.join(f'<a href="#part-{i}">{esc(t)}</a>' for i,t in enumerate(['Tổng quan','Phạm vi kiểm thử','Kết quả kịch bản','Bằng chứng','Cải thiện'])) +
           '<a href="#grading">Hệ thống chấm thế nào?</a><a href="#missed">Các hành vi bị bỏ sót</a><a href="#run-history">Lịch sử các lần chạy</a><a href="/report.html">Báo cáo từng phiên ↗</a></nav><small>Kết luận dựa trên bằng chứng<br>Dữ liệu phiên đã lưu</small></aside>',
           '<main><header class="dash-header"><div><p class="eyebrow">SOC / DASHBOARD ĐÁNH GIÁ</p><h1>Khả năng phát hiện tấn công</h1><p>Nhìn lại các lần kiểm thử để biết SOC phát hiện được gì và cần cải thiện ở đâu.</p></div>',
           f'<div class="actions"><a class="button" href="/api/soc-assessment/{snapshot}/report.docx">↓ Xuất báo cáo Word</a><a href="/assessment.html">↻ Đọc dữ liệu mới</a></div></header>',
           f'<div class="scope-strip"><strong>Bộ đánh giá đang chọn</strong><span>{data["unique_scenarios"]} kịch bản · {n} lượt kiểm thử</span><span>Mốc dữ liệu: {esc(data["as_of"][:10])}</span><a href="#run-history">Xem {history["journals"]} nhật ký đã lưu ↓</a></div>',
           '<section id="part-0" class="overview"><h2>'+esc(headings[0])+'</h2><div class="kpi-grid">']
    for title,value,caption in cards:
        out.append(f'<article class="kpi"><span>{esc(title)}</span><strong>{esc(value)}</strong><small>{esc(caption)}</small></article>')
    out.append('</div><div class="chart-grid"><article class="panel"><div class="panel-heading"><h3>Kết quả kiểm thử SOC</h3><span>Đơn vị: lượt kịch bản</span></div><div class="distribution">')
    colors = ['#1e9875','#d99a22','#db6170','#8495b1']
    for i,(key,count) in enumerate(data['distribution'].items()):
        out.append(f'<div class="distribution-row"><span class="dot tone-{i}"></span><span>{esc(LABELS[key])}</span><strong>{count}</strong><meter min="0" max="{max(n,1)}" value="{count}">{count}/{n}</meter></div>')
    out.append('</div><p class="note">Mỗi lượt chỉ thuộc một nhóm. “Cần đối chiếu” không được tính là SOC bỏ sót.</p></article><article class="panel verdict-panel"><p class="eyebrow">KẾT LUẬN CHO NGƯỜI XEM</p>')
    out.append('<h3>'+ (f'SOC phát hiện đầy đủ {full}/{eligible} lượt đã xác minh.' if eligible else 'Cần xác minh kết quả trước khi chấm khả năng phát hiện.')+'</h3>')
    out.append(f'<p>Đã có {n} lượt kiểm thử trong bộ đánh giá. {pending} lượt cần đối chiếu thêm hành vi và cảnh báo.</p><a href="#part-4">Xem việc cần xử lý →</a><div class="trust"><strong>{eligible}/{n}</strong><span>Lượt có đủ căn cứ để kết luận</span></div>')
    out.append('<p class="note">Cảnh báo sai: cần phiên hoạt động bình thường được gán nhãn để đánh giá.</p></article></div></section>')
    out.append('<section id="grading"><h2>Hệ thống của bạn đang được chấm như thế nào?</h2><div class="grading-grid">')
    for number,title,description in [
        ('01','Chọn điều cần kiểm tra','Chốt trước các hành vi mà SOC cần phát hiện. Bước chuẩn bị và dọn dẹp không tính là mục tiêu phát hiện.'),
        ('02','Xác nhận hành vi đã xảy ra','Kiểm tra bằng chứng trên máy được thử. Lệnh chạy xong chưa đủ để kết luận hành vi thành công.'),
        ('03','Tìm cảnh báo đúng hành vi','Đối chiếu cùng máy, thời điểm và nội dung. Cảnh báo khác xuất hiện cùng lúc không được tính là phát hiện.'),
        ('04','Kết luận và chỉ ra việc cần sửa','Tổng hợp thành đầy đủ, một phần, không thấy phát hiện hoặc cần đối chiếu. Mỗi kết luận phải mở được bằng chứng.')]:
        out.append(f'<article class="panel"><span class="priority">{number}</span><h3>{title}</h3><p>{description}</p></article>')
    out.append(f'</div><div class="scope-strip"><strong>Cách đọc tỷ lệ</strong><span>{full} lượt phát hiện đầy đủ / {eligible} lượt đủ bằng chứng để chấm.</span><span>Tổng đã chạy: {n} lượt; cần đối chiếu: {pending} lượt.</span></div><p class="note">Khi chưa có lượt đủ bằng chứng, tỷ lệ hiển thị “Chờ xác minh”. Hệ thống không tự cho điểm tốt/xấu hoặc coi các lượt này là bỏ sót.</p></section>')
    out.append(f'<section id="part-1"><h2>{esc(headings[1])}</h2><article class="panel"><h3>Khả năng phát hiện theo nhóm kiểm thử</h3><p class="note">Tỷ lệ tính trên mục tiêu hành vi đã đủ bằng chứng. Nhóm cần xác minh được giữ màu xám.</p><div class="capability-bars">')
    grouped={}
    for case in data['cases']:
        item=grouped.setdefault(case_name(case), {'detected':0,'eligible':0,'planned':0})
        item['detected']+=case['detected']
        item['eligible']+=case['detected']+case[suite.ABSENT]
        item['planned']+=case['behavior_count']
    for name,item in grouped.items():
        value=item['detected'];den=item['eligible']
        caption=f'{value}/{den} mục tiêu · {100*value/den:.0f}%' if den else f'Cần xác minh · {item["planned"]} mục tiêu dự kiến'
        out.append(f'<div class="capability-row"><strong>{esc(name)}</strong><span>{esc(caption)}</span><meter min="0" max="{max(den,1)}" value="{value}">{esc(caption)}</meter></div>')
    out.append('</div></article><h3 class="coverage-heading">Phạm vi kỹ thuật ATT&CK</h3><p>Mỗi ô là một kỹ thuật trong bộ thử. Màu thể hiện kết quả đã được xác minh, không phải số lượng cảnh báo.</p><div class="coverage-grid">')
    for row in data['coverage']:
        state = 'detected' if row['detected'] else 'missed' if row['eligible'] else 'pending'
        caption = f'{row["detected"]}/{row["eligible"]} mục tiêu được phát hiện' if row['eligible'] else 'Cần xác minh kết quả'
        ids = {b['execution_id'] for b in data['behaviors'] if row['technique'] in b['techniques']}
        names = ', '.join(dict.fromkeys(case_name(c) for c in data['cases'] if c['execution_id'] in ids))
        out.append(f'<details class="technique {state}"><summary><strong>{esc(row["technique"])}</strong><span>{esc(caption)}</span></summary><p>{esc(names)}</p><p>{row["planned"]} mục tiêu trong kế hoạch.</p><a href="#part-2">Xem kịch bản liên quan ↓</a></details>')
    out.append('</div><p class="note">ATT&CK là danh mục kỹ thuật tấn công. Các ô ngoài bộ thử không được chấm. Mapping theo tactic cần được rà soát trước khi mở rộng biểu đồ.</p></section>')
    out.append(f'<section id="part-2"><h2>{esc(headings[2])}</h2><p>Bấm vào một kịch bản để xem các bước đã chạy, kết quả cảnh báo và việc cần kiểm tra.</p>')
    for case in data['cases']:
        run = lookup.get(case['execution_id'], {})
        counts = f'{run.get("completed_steps", "—")}/{run.get("steps", "—")} bước hoàn tất'
        alerts = str(run['alerts']) if run.get('alerts') is not None else '—'
        out.append(f'<details class="run-card" id="run-{case["execution_id"]}"><summary><span class="run-icon">▤</span><span class="run-name"><strong>{esc(case_name(case))}</strong><small>{esc(counts)} · {alerts} cảnh báo trong báo cáo</small></span><span class="badge {esc(case["outcome"])}">{esc(LABELS[case["outcome"]])}</span><span>＋</span></summary><div class="run-body"><p>{esc(case_explanation(data,case))}</p>')
        rows=[]
        for b in data['behaviors']:
            if b['execution_id']!=case['execution_id']:continue
            refs=' · '.join('Rule '+str(e['rule_id']) for e in b['evidence']) or 'Cần đối chiếu'
            rows.append([str(b['step']),esc(', '.join(b['techniques'])),esc(BEHAVIOR_LABELS[b['assessment_status']]),esc(refs)])
        out.append(table(['Bước','Kỹ thuật','Kết quả đánh giá','Cảnh báo phù hợp'],rows))
        out.append(f'<p><a href="#evidence-{case["execution_id"]}">Xem bằng chứng ↓</a> · <a href="/report.html?execution={case["execution_id"]}">Mở báo cáo phiên ↗</a></p><p class="note">Cảnh báo xuất hiện trong báo cáo không tự chứng minh phát hiện đúng hành vi.</p></div></details>')
    out.append('</section>')
    missed = [b for b in data['behaviors'] if b['soc_verdict'] == suite.ABSENT]
    out.append('<section id="missed"><h2>SOC đã bỏ sót những gì?</h2>')
    if not missed:
        out.append('<div class="panel"><h3>Chưa xác nhận trường hợp bỏ sót trong bộ đánh giá.</h3><p>Các lượt đang cần xác minh được giữ riêng. Điều này không khẳng định SOC phát hiện được mọi tấn công.</p><a href="#part-4">Xem các bước cần đối chiếu →</a></div>')
    for b in missed:
        case=next(c for c in data['cases'] if c['execution_id']==b['execution_id'])
        out.append(f'<article class="panel"><h3>{esc(case_name(case))} · Bước {b["step"]}</h3><p>Kỹ thuật: {esc(", ".join(b["techniques"]))}. Hành vi đã được xác minh, có dữ liệu ghi nhận nhưng không có cảnh báo đáp ứng tiêu chí.</p><p><strong>Hướng kiểm tra:</strong> đối chiếu quy tắc cảnh báo với nội dung log. Nguyên nhân cụ thể cần kỹ thuật viên xác nhận.</p><p><strong>Kiểm tra lại:</strong> chạy lại cùng hành vi và tiêu chí trong phạm vi đã được duyệt sau khi sửa.</p><a href="#evidence-{b["execution_id"]}">Xem bằng chứng →</a></article>')
    out.append('</section>')
    out.append(f'<section id="part-3"><h2>{esc(headings[3])}</h2><p>Đường đối chiếu: hành vi thực tế → dữ liệu ghi nhận → cảnh báo phù hợp → kết luận.</p>')
    for case in data['cases']:
        out.append(f'<details class="evidence-card" id="evidence-{case["execution_id"]}"><summary>{esc(case_name(case))} · Xem bằng chứng</summary>')
        for b in data['behaviors']:
            if b['execution_id']!=case['execution_id']:continue
            actual=b['ground_truth'].get('event_time') or 'Cần mốc hành vi đã xác minh'
            alert=', '.join(e['timestamp'] for e in b['evidence']) or 'Cần cảnh báo được đối chiếu'
            first=min((suite.instant(e['timestamp']) for e in b['evidence']),default=None)
            occurred=suite.instant(b['ground_truth'].get('event_time'))
            delay=f'{(first-occurred).total_seconds():g} giây' if first and occurred and first>=occurred and b['soc_verdict']==suite.DETECTED else 'Cần cặp thời điểm đã xác minh'
            out.append(f'<div class="timeline"><strong>Bước {b["step"]} · {esc(", ".join(b["techniques"]))}</strong><span>Hành vi: {esc(actual)}</span><span>→</span><span>Cảnh báo: {esc(alert)}</span><span>Độ trễ: {esc(delay)}</span></div>')
            for ref in b['evidence']:
                out.append(f'<p class="mono">{esc(ref["index"])}/{esc(ref["document_id"])} · Rule {esc(ref["rule_id"])}</p>')
        out.append(f'<small class="mono">Phiên {case["execution_id"]}</small></details>')
    out.append(f'<details><summary>Cách tính và phiên bản dữ liệu</summary><p>{esc(data["scope"])}</p><p>Phát hiện đầy đủ / tổng lượt đã chạy: {full}/{n}. Phát hiện đầy đủ / lượt đã xác minh: {full}/{eligible}. Mẫu số bằng 0 không được quy thành tỷ lệ phát hiện 0%.</p><p class="mono">{snapshot}</p><a href="/api/soc-assessment/{snapshot}">Tải dữ liệu đối chiếu</a></details></section>')
    out.append(f'<section id="part-4"><h2>{esc(headings[4])}</h2><div class="recommendations">')
    for i,r in enumerate(data['recommendations'],1):
        out.append(f'<article><span class="priority">{i:02}</span><div><h3>{esc(plain_action(r["reason"]))}</h3><p>Áp dụng cho {len(r["cases"])} bước kiểm thử. Đánh giá lại sau khi bổ sung bằng chứng.</p></div></article>')
    out.append('</div></section><section id="run-history"><h2>Lịch sử các lần chạy</h2>')
    out.append(f'<p>{history["journals"]} nhật ký hợp lệ · {history["started"]} lượt có dấu vết bắt đầu · {history["reports"]} báo cáo đi kèm. Các lượt ngoài bộ đánh giá được xem riêng và không làm thay đổi tỷ lệ ở trên.</p>')
    state_names={'completed':'Hoàn tất','failed':'Có lỗi','stopped':'Đã dừng','blocked':'Bị chặn','running':'Đang chạy','preview':'Bản xem trước'}
    rows=[]
    for i,r in enumerate(history['rows'],1):
        stamp=(r['time'] or 'Cần mốc thời gian').replace('T',' ')[:19]
        rows.append([str(i),f'<a href="/report.html?execution={r["execution_id"]}">{esc(r["name"])}</a>',esc(stamp),
                     esc(state_names.get(r['state'],'Cần kiểm tra trạng thái')),f'{r["completed_steps"]}/{r["steps"]}',
                     str(r['alerts']) if r['alerts'] is not None else '—',esc(LABELS.get(r['outcome'],'Ngoài bộ đánh giá'))])
    out.append('<details open><summary>Xem các nhật ký (thời gian UTC)</summary>'+table(['STT','Lượt kiểm thử','Thời gian','Thực thi','Bước hoàn tất','Cảnh báo lưu','Đánh giá SOC'],rows)+'</details>')
    if history['unreadable']:out.append(f'<p>{history["unreadable"]} nhật ký cần kiểm tra định dạng hoặc khả năng truy cập.</p>')
    out.append('</section><footer>Kết quả trong phạm vi bộ thử đã chọn · Bằng chứng kỹ thuật luôn có thể mở để kiểm tra</footer></main></body></html>')
    return ''.join(out).encode('utf-8')
