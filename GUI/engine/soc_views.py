"""Server-side HTML for the SOC assessment dashboard (five screens, light theme).

Charts are SVG and CSS classes only: the GUI CSP forbids inline styles and scripts.
"""
import html
from datetime import timedelta
from urllib.parse import urlencode

from tools import evaluate_soc_suite as suite
from .soc_model import (GENERIC as GENERIC_IDS, TACTICS, STATE_LABELS, TIERS, TIER_LABELS, QUICK, INPUT_FORMAT, VN,
                        model, parse_window, trend)

PAGES = (('overview', 'Tổng quan'), ('coverage', 'Phạm vi phát hiện'), ('attacks', 'Phân tích tấn công'),
         ('evidence', 'Bằng chứng'), ('recommendations', 'Khuyến nghị'))
TITLES = {'overview': 'Đánh giá năng lực phát hiện của hệ thống SOC', 'coverage': 'Phạm vi phát hiện',
          'attacks': 'Phân tích tấn công', 'evidence': 'Bằng chứng', 'recommendations': 'Khuyến nghị cải thiện'}
PAGE_SIZE = 25
TIER_PILL = {'det': 'good', 'spec': 'good soft', 'seen': 'info', 'none': 'bad'}
FILTERS = (('all', 'Tất cả'), ('det', 'Có bước khớp ATT&CK'), ('none', 'Có bước không thấy cảnh báo'))
TIER_HELP = {
    'det': 'Cảnh báo của rule có mã ATT&CK trùng kỹ thuật được thử, hoặc bộ đánh giá đã kết luận phát hiện.',
    'spec': 'Cảnh báo của rule có gắn mã ATT&CK (không phải rule chung) nhưng mã chưa trùng kỹ thuật được thử.',
    'seen': 'Chỉ có cảnh báo chung như tạo tiến trình hoặc PowerShell; SOC có ghi nhận nhưng chưa gắn kỹ thuật.',
    'none': 'Không có cảnh báo nào trong cửa sổ thời gian của bước, hoặc bộ đánh giá kết luận không thấy phát hiện.'}


def esc(value):
    return html.escape(str(value), quote=True)


def when(value):
    parsed = suite.instant(value or '')
    return parsed.astimezone(VN).strftime('%d/%m/%Y %H:%M:%S') if parsed else (value or '—')


def day(value):
    parsed = suite.instant(value or '')
    return parsed.astimezone(VN).strftime('%d/%m/%Y') if parsed else '—'


WINDOW_KEYS = ('range', 'from', 'to')


class Page:
    def __init__(self, m, query, data=None):
        self.m, self.q, self.data = m, query, data

    def window_params(self):
        w = self.m['window']
        if not w or not w['active']:
            return {}
        return {k: self.q[k] for k in WINDOW_KEYS if self.q.get(k)}

    def url(self, page='overview', anchor='', keep=True, **extra):
        params = {**(self.window_params() if keep else {}), **{k: v for k, v in extra.items() if v not in (None, '')}}
        base = '/assessment.html' if page == 'overview' else f'/assessment/{page}'
        return base + ('?' + urlencode(params) if params else '') + (f'#{anchor}' if anchor else '')


def pill(tier, text=None):
    return f'<span class="pill {TIER_PILL[tier]}">{esc(text or TIER_LABELS[tier])}</span>'


def seg_bar(counts, label=''):
    total = sum(counts.get(k, 0) for k in TIERS) or 1
    x, rects = 0.0, []
    for tier in TIERS:
        n = counts.get(tier, 0)
        if n:
            w = 100 * n / total
            rects.append(f'<rect class="c-{tier}" x="{x:.2f}" width="{w:.2f}" height="10"/>')
            x += w
    return (f'<svg class="seg" viewBox="0 0 100 10" preserveAspectRatio="none" role="img" aria-label="{esc(label)}">'
            f'<rect class="c-track" width="100" height="10"/>{"".join(rects)}</svg>')


def legend():
    return '<ul class="legend">' + ''.join(f'<li><i class="sw c-{k}"></i>{esc(TIER_LABELS[k])}</li>' for k in TIERS) + '</ul>'


def panel(title, body, sub='', anchor=''):
    ident = f' id="{anchor}"' if anchor else ''
    return (f'<section class="panel"{ident}><header><h3>{esc(title)}</h3>' + (f'<span class="muted">{esc(sub)}</span>' if sub else '')
            + f'</header>{body}</section>')


def kpi(title, value, caption):
    return f'<article class="kpi"><span>{esc(title)}</span><strong>{esc(value)}</strong><small>{esc(caption)}</small></article>'


SPRITE = ('<svg class="symbols" aria-hidden="true"><symbol id="radar" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/>'
          '<path d="M12 12 20 4M12 3v3M3 12h3"/><circle cx="12" cy="12" r="1"/></symbol><symbol id="layers" viewBox="0 0 24 24"><path d="m12 3 10 5-10 5L2 8Zm-9 9 9 5 9-5M3 16l9 5 9-5"/></symbol>'
          '<symbol id="clock" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></symbol><symbol id="settings" viewBox="0 0 24 24"><path d="M4 7h16M4 17h16"/><circle cx="8" cy="7" r="3"/><circle cx="16" cy="17" r="3"/></symbol>'
          '<symbol id="chart" viewBox="0 0 24 24"><path d="M4 20V4m0 16h16M8 16v-5m4 5V8m4 8v-3"/></symbol><symbol id="file" viewBox="0 0 24 24"><path d="M14 2H5v20h14V7Zm0 0v6h5M8 13h8M8 17h5"/></symbol></svg>')
SIDEBAR = ('<aside class="sidebar"><a class="brand" href="/"><span class="brand-icon"><svg><use href="#radar"/></svg></span><span>SOC<span class="brand-light">Console</span></span></a>'
           '<div class="workspace"><span class="workspace-icon">S</span><div><strong>SOC Lab</strong><small>Môi trường khảo sát nội bộ</small></div><span class="dots">···</span></div>'
           '<a href="/#flow" class="workspace-mode"><span>Ứng dụng / Luồng hệ thống</span><span aria-hidden="true">⇄</span></a>'
           '<p class="nav-label">KHÔNG GIAN LÀM VIỆC</p><nav aria-label="Điều hướng chính"><div class="nav-group"><a href="/#survey" class="nav-item"><svg><use href="#radar"/></svg>Khảo sát mục tiêu</a>'
           '<a href="/#history" class="nav-item nav-child"><svg><use href="#clock"/></svg>Lịch sử khảo sát</a></div><div class="nav-group"><a href="/#scenario" class="nav-item"><svg><use href="#file"/></svg>Sinh kịch bản</a>'
           '<a href="/#library" class="nav-item nav-child"><svg><use href="#layers"/></svg>Kho kịch bản</a><a href="/#abilities" class="nav-item nav-child"><svg><use href="#layers"/></svg>Kho hành vi</a></div>'
           '<a href="/report.html" class="nav-item"><svg><use href="#file"/></svg>Báo cáo thực thi</a>'
           '<a href="/assessment.html" class="nav-item selected" aria-current="page"><svg><use href="#chart"/></svg>Đánh giá hệ thống</a>'
           '<a href="/#config" class="nav-item"><svg><use href="#settings"/></svg>Cấu hình kết nối</a></nav>'
           '<button id="theme-toggle" class="button secondary theme-toggle" type="button" aria-pressed="false">☾ Giao diện tối</button></aside>')


def docx_query(p):
    params = p.window_params()
    return '?' + urlencode(params) if params else ''


def time_bar(p, current):
    w = p.m['window']
    chips = ''.join(f'<a class="chip{" on" if w["quick"] == k else ""}" href="{esc(p.url(current, keep=False, range=None if k == "all" else k))}">{esc(label)}</a>'
                    for k, label in QUICK)
    start = w['start'].astimezone(VN).strftime(INPUT_FORMAT) if w['start'] else ''
    end = (w['end'] - timedelta(minutes=1)).astimezone(VN).strftime(INPUT_FORMAT) if w['end'] else ''
    action = '/assessment.html' if current == 'overview' else f'/assessment/{current}'
    note = f'<p class="note">{esc(w["error"])}</p>' if w['error'] else ''
    return (f'<form class="timebar" method="get" action="{action}"><div class="quick">{chips}</div>'
            f'<label>Từ <input type="datetime-local" name="from" value="{esc(start)}"></label>'
            f'<label>Đến <input type="datetime-local" name="to" value="{esc(end)}"></label>'
            '<button class="button secondary" type="submit">Áp dụng</button>'
            '<span class="tz">Giờ Việt Nam (UTC+7)</span></form>' + note)


def shell(p, current, body):
    m = p.m
    nav = ''.join(f'<a href="{esc(p.url(i))}" class="{"on" if i == current else ""}">{esc(label)}</a>' for i, label in PAGES)
    t = m['totals']
    scope = (f'{t["runs"]} lần chạy · {t["steps"]} bước kiểm thử · {day(t["first"])} – {day(t["last"])} (UTC+7)' if t['runs']
             else 'Chưa có lần chạy nào đủ dữ liệu để đánh giá' if not m['window']['active'] else 'Không có lần chạy nào trong khoảng thời gian đã chọn')
    return ('<!doctype html><html lang="vi"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" href="data:,">'
            f'<title>{esc(TITLES[current])} | SOC Console</title><link rel="stylesheet" href="/shell.css"><link rel="stylesheet" href="/polish.css">'
            '<link rel="stylesheet" href="/assessment.css"><script src="/assessment.js" defer></script>'
            f'<body class="dash" data-version="{esc(m["version"])}">{SPRITE}{SIDEBAR}'
            '<main><header class="topbar"><div><span class="crumb">Không gian làm việc</span><span class="slash">/</span>'
            f'<strong>Đánh giá hệ thống</strong></div><span class="live" id="live">● Tự động cập nhật</span></header>'
            f'<div class="page"><header class="top"><div><p class="eyebrow">Đánh giá hệ thống</p><h1>{esc(TITLES[current])}</h1><p class="lead">{esc(scope)}</p></div>'
            f'<div class="top-actions"><a class="button primary" href="/api/soc-assessment/{esc(m["snapshot_id"])}/report.docx{esc(docx_query(p))}">Xuất báo cáo Word</a></div></header>'
            f'{time_bar(p, current)}<nav class="tabs" aria-label="Màn hình đánh giá">{nav}</nav>'
            f'{body}<footer>Tổng hợp từ {t["runs"]} trong {t["all_runs"]} lần chạy đã lưu: chỉ lấy các lần có bước hoàn tất và có dữ liệu cảnh báo theo từng bước. '
            f'Mức phát hiện dựa trên cảnh báo nằm trong cửa sổ thời gian của bước, chưa xác minh độc lập hành vi. '
            f'Mã snapshot: <code>{esc(m["snapshot_id"][:12])}</code></footer></div></main></body></html>').encode('utf-8')


def stage_rows(stages):
    out = ['<div class="stages">']
    for s in stages:
        c = s['counts']
        out.append(f'<div class="stage"><div class="stage-head"><strong>{esc(s["name"])}</strong><span class="muted">{esc(s["vn"])}</span>'
                   f'<span class="stage-rate">{s["techniques"]} kỹ thuật · {s["steps"]} bước</span></div>'
                   f'{seg_bar(c, s["name"])}</div>')
    return ''.join(out) + '</div>' + legend()


def rule_table(rules, limit=None):
    rows = ''.join(f'<tr><td><code>{esc(r["id"])}</code></td><td>{esc(r.get("description") or "—")}'
                   + (' <span class="tag">rule chung</span>' if r['generic'] else '')
                   + f'</td><td>{esc(", ".join(r.get("mitre") or []) or "—")}</td><td>{esc(r.get("level", "—"))}</td><td class="num">{r["count"]}</td></tr>' for r in rules[:limit])
    return ('<div class="scroll"><table><thead><tr><th>Rule</th><th>Mô tả</th><th>ATT&amp;CK</th><th>Mức</th><th class="num">Cảnh báo</th></tr></thead><tbody>'
            + rows + '</tbody></table></div>')


def gap_cards(m, limit=None):
    return ''.join(f'<article class="miss"><div><strong>{esc(r["name"])}</strong><code>{esc(", ".join(r["techniques"]))}</code>'
                   f'<p>{esc(r["why"])}</p><small>{esc(r["scenario"])}</small></div>{pill("none")}</article>' for r in m['missed'][:limit])


def run_row(p, r):
    techs = ', '.join(r['techniques'][:4]) + (' …' if len(r['techniques']) > 4 else '')
    return (f'<tr><td><a href="{esc(p.url("attacks", "detail", run=r["id"]))}"><b>{esc(r["name"])}</b></a></td><td>{esc(when(r["time"]))}</td>'
            f'<td>{sum(r["counts"].values())}</td><td>{esc(techs or "—")}</td><td class="num">{r["alerts"]}</td>'
            f'<td class="bar-cell">{seg_bar(r["counts"], r["name"])}</td></tr>')


RUN_HEAD = ('<thead><tr><th>Kịch bản</th><th>Thời gian (UTC+7)</th><th>Bước</th><th>Kỹ thuật</th>'
            '<th class="num">Cảnh báo theo bước</th><th>Mức phát hiện</th></tr></thead>')


GRADE_CLASS = {'Kém': 'poor', 'Trung bình': 'fair', 'Tốt': 'good'}


def overall_card(o):
    if not o:
        return ''
    cls = GRADE_CLASS[o['grade']]
    marker = max(0.5, min(99.5, o['score']))
    scale = ('<svg class="scale" viewBox="0 0 100 12" preserveAspectRatio="none" role="img" aria-label="Thang điểm 0 đến 100">'
             '<rect class="g-poor" x="0" width="40" height="6" y="3"/><rect class="g-fair" x="40" width="30" height="6" y="3"/><rect class="g-good" x="70" width="30" height="6" y="3"/>'
             f'<rect class="g-mark" x="{marker - 0.6:.1f}" width="1.2" height="12" y="0"/></svg>')
    rows = ''.join(f'<li><span>{esc(pl["label"])}</span><svg class="seg" viewBox="0 0 100 10" preserveAspectRatio="none"><rect class="c-track" width="100" height="10"/>'
                   f'<rect class="c-pillar" width="{pl["value"]:.1f}" height="10"/></svg><b>{pl["value"]:.0f}%</b><small>× {round(pl["weight"] * 100)}% = {pl["points"]:.1f}</small></li>'
                   for pl in o['pillars'])
    notes = ''.join(f'<p class="note">{esc(x)}</p>' for x in o['notes'])
    todo = ''.join(f'<li>{esc(x)}</li>' for x in o['todo'])
    return (f'<section class="panel overall" id="overall"><div class="overall-head"><div><h3>Đánh giá toàn hệ thống</h3>'
            f'<p class="muted">Tổng hợp {o["steps"]} bước kiểm thử qua 4 trụ cột có trọng số</p></div>'
            f'<div class="grade-box"><span class="grade {cls}">{esc(o["grade"])}</span><strong>{o["score"]}<small>/100</small></strong></div></div>'
            f'{scale}<div class="scale-labels"><span>Kém &lt; 40</span><span>Trung bình 40 – 69</span><span>Tốt ≥ 70</span></div>'
            f'<ul class="pillars">{rows}</ul>{notes}'
            + (f'<div class="next"><b>Để nâng hạng</b><ul class="plain">{todo}</ul></div>' if todo else '')
            + '<details><summary>Cách tính</summary><p class="muted">Điểm = 25% Ghi nhận + 40% Phát hiện + 20% Độ phủ + 15% Chất lượng cảnh báo. '
              'Ghi nhận: % bước có cảnh báo. Phát hiện: khớp kỹ thuật ATT&amp;CK tính 100%, cảnh báo gắn ATT&amp;CK nhưng sai mã tính 50%. '
              'Độ phủ: số giai đoạn ATT&amp;CK đã thử trên 14. Chất lượng: 100% trừ tỷ lệ cảnh báo thuộc ba rule chung. '
              'Xếp hạng: dưới 40 là Kém, 40–69 là Trung bình, từ 70 là Tốt; Tốt cần Phát hiện từ 60% và Ghi nhận từ 90%; Phát hiện dưới 20% thì xếp Kém. '
              'Trọng số và ngưỡng là mô hình chấm do dự án đề xuất, không phải chuẩn của NIST hay MITRE. '
              'Chưa đưa vào điểm: thời gian phát hiện và cảnh báo sai (chưa có dữ liệu).</p></details></section>')


def day_label(r):
    return f'{r["day"][8:10]}/{r["day"][5:7]}/{r["day"][:4]}'


def trend_panel(p):
    rows = trend(p.data) if p.data else []
    if not rows:
        return ''
    w, h, left, right, top, bottom = 640, 190, 40, 622, 12, 28
    plot = h - top - bottom
    y = lambda v: top + plot * (1 - v / 100)
    x = lambda i: left + (right - left) * (i / (len(rows) - 1) if len(rows) > 1 else 0.5)
    grid = ''.join(f'<line class="gl" x1="{left}" x2="{right}" y1="{y(v):.1f}" y2="{y(v):.1f}"/>'
                   f'<text class="gt" x="{left - 6}" y="{y(v) + 4:.1f}" text-anchor="end">{v}</text>' for v in (0, 40, 70, 100))
    day_line = ' '.join(f'{x(i):.1f},{y(r["score"]):.1f}' for i, r in enumerate(rows))
    cum_line = ' '.join(f'{x(i):.1f},{y(r["cum_score"]):.1f}' for i, r in enumerate(rows))
    dots, labels, body = [], [], ''
    for i, r in enumerate(rows):
        href = p.url('overview', keep=False, **{'from': f'{r["day"]}T00:00', 'to': f'{r["day"]}T23:59'})
        cls = GRADE_CLASS[r['grade']]
        dots.append(f'<a href="{esc(href)}"><circle class="pt pt-{cls}" cx="{x(i):.1f}" cy="{y(r["score"]):.1f}" r="5">'
                    f'<title>{esc(day_label(r))}: {r["score"]} điểm ({esc(r["grade"])})</title></circle></a>')
        labels.append(f'<text class="gt" x="{x(i):.1f}" y="{h - 8}" text-anchor="middle">{esc(r["day"][8:10] + "/" + r["day"][5:7])}</text>')
        small = ' <span class="tag">mẫu nhỏ</span>' if r['steps'] < 10 else ''
        body += (f'<tr><td><a href="{esc(href)}">{esc(day_label(r))}</a></td><td class="num">{r["runs"]}</td><td class="num">{r["steps"]}{small}</td>'
                 f'<td class="num"><b>{r["score"]}</b> <span class="grade-mini {cls}">{esc(r["grade"])}</span></td>'
                 f'<td class="num">{r["cum_score"]} <span class="muted">({r["cum_steps"]} bước)</span></td></tr>')
    svg = (f'<svg class="trend" viewBox="0 0 {w} {h}" role="img" aria-label="Điểm hệ thống theo ngày">{grid}'
           f'<polyline class="ln-cum" points="{cum_line}"/><polyline class="ln-day" points="{day_line}"/>{"".join(dots)}{"".join(labels)}</svg>')
    key = ('<ul class="legend"><li><i class="sw ln-day-sw"></i>Điểm của các lần chạy trong ngày</li>'
           '<li><i class="sw ln-cum-sw"></i>Điểm lũy kế từ đầu đến hết ngày</li></ul>')
    table = ('<div class="scroll"><table><thead><tr><th>Ngày (UTC+7)</th><th class="num">Lần chạy</th><th class="num">Bước</th><th class="num">Điểm trong ngày</th>'
             f'<th class="num">Lũy kế</th></tr></thead><tbody>{body}</tbody></table></div>')
    note = ('<p class="muted">Bấm một ngày để xem toàn bộ màn hình đánh giá của ngày đó. Điểm trong ngày chỉ tính các lần chạy bắt đầu trong ngày, '
            'nên độ phủ chỉ gồm các giai đoạn đã thử hôm đó; ngày ít bước ("mẫu nhỏ") chỉ mang tính tham khảo. '
            'Điểm chỉ thay đổi khi có lần chạy mới. Việc chấm dùng bản kiểm kê rule hiện tại của Wazuh vì hệ thống chưa lưu lịch sử thay đổi rule.</p>')
    return panel('Điểm hệ thống theo thời gian', svg + key + table + note, 'mỗi ngày một mốc', 'trend')


def overview(p):
    m = p.m
    t = m['totals']
    if not t['runs']:
        return ('<p class="empty">Không có lần chạy nào có bước hoàn tất trong khoảng thời gian này. Chọn khoảng khác hoặc <a href="/assessment.html">xem tất cả</a>.</p>'
                if m['window']['active'] else '<p class="empty">Chưa có lần chạy nào đủ dữ liệu để đánh giá.</p>') + trend_panel(p)
    cards = [kpi('Lần chạy được đánh giá', t['runs'], f'trong {t["all_runs"]} lần chạy đã lưu'),
             kpi('Bước kiểm thử', t['steps'], f'{t["techniques"]} kỹ thuật · {t["tactics"]} giai đoạn'),
             kpi('SOC ghi nhận', f'{t["seen_pct"]}%', f'{t["seen"]}/{t["steps"]} bước có cảnh báo'),
             kpi('Cảnh báo gắn ATT&CK', f'{t["mapped_pct"]}%', f'{t["mapped"]}/{t["steps"]} bước'),
             kpi('Khớp kỹ thuật', f'{t["matched_pct"]}%', f'{t["matched"]}/{t["steps"]} bước')]
    tier_rows = ''.join(f'<li><i class="sw c-{k}"></i><div><strong>{esc(TIER_LABELS[k])}</strong><small>{esc(TIER_HELP[k])}</small></div>'
                        f'<b>{t["tiers"][k]}</b><span class="muted">{round(100 * t["tiers"][k] / t["steps"])}%</span></li>' for k in TIERS)
    levels = panel('Mức độ phát hiện theo bước', seg_bar(t['tiers'], 'Mức độ phát hiện') + f'<ul class="tiers">{tier_rows}</ul>'
                   '<p class="muted">Mỗi bước được xếp vào mức cao nhất mà bằng chứng đạt được.</p>', f'{t["steps"]} bước')
    side = levels
    if m['missed']:
        side += panel('Bước không thấy cảnh báo', gap_cards(m, 3) + f'<a href="{esc(p.url("attacks", "missed"))}">Xem tất cả {len(m["missed"])} bước →</a>')
    recent = ''.join(run_row(p, r) for r in m['runs'][:8])
    return (overall_card(m['overall']) + trend_panel(p) + f'<div class="kpis">{"".join(cards)}</div>'
            f'<div class="grid-2">{panel("Phát hiện theo giai đoạn tấn công", stage_rows(m["stages"]), "bước kiểm thử")}<div class="stack">{side}</div></div>'
            + panel('Rule được kích hoạt nhiều nhất', rule_table(m['rules'], 8), f'{t["alerts"]:,} cảnh báo duy nhất · {t["rules"]} rule')
            + panel('Các lần chạy gần đây', f'<div class="scroll"><table>{RUN_HEAD}<tbody>{recent}</tbody></table></div>'
                    f'<a href="{esc(p.url("attacks", "runs"))}">Xem tất cả {t["runs"]} lần chạy →</a>'))


def coverage(p):
    m = p.m
    cols = []
    for tid, name, vn in TACTICS:
        items = sorted((x for x in m['techs'].values() if x['tactic'] == tid), key=lambda x: x['id'])
        if items:
            cells = ''.join(f'<a class="cell c-{x["cat"]}" href="{esc(p.url("coverage", "tech", tech=x["id"]))}"><b>{esc(x["id"])}</b>'
                            f'<small>{x["steps"]} bước</small></a>' for x in items)
            cols.append(f'<div class="col"><header><b>{esc(name)}</b><small>{esc(vn)}</small></header>{cells}</div>')
    matrix = panel('Ma trận kỹ thuật ATT&CK đã kiểm thử', f'<div class="scroll"><div class="matrix">{"".join(cols)}</div></div>{legend()}'
                   '<p class="muted">Màu thể hiện mức cao nhất đạt được ở kỹ thuật đó. Mỗi kỹ thuật được xếp vào một giai đoạn chính theo danh mục ATT&amp;CK.</p>',
                   'bấm một ô để xem chi tiết')
    detail = ''
    x = m['techs'].get(p.q.get('tech', ''))
    if x:
        names = ''.join(f'<li>{esc(n)} <span class="muted">× {c}</span></li>' for n, c in x['names'].most_common(6))
        rules = ''.join(f'<li><code>{esc(r)}</code> × {c} <span class="muted">{esc(m["rule_text"].get(r, ""))}</span></li>' for r, c in x['rules'].most_common(6))
        detail = panel(f'Kỹ thuật {x["id"]}', f'<p>{len(x["runs"])} lần chạy · {x["steps"]} bước · <a href="{esc(p.url("evidence", "ledger", tech=x["id"]))}">Xem bằng chứng →</a></p>{seg_bar(x["tiers"], x["id"])}{legend()}'
                       f'<div class="grid-2"><div><h4>Bước đã thử</h4><ul class="plain">{names}</ul></div>'
                       + (f'<div><h4>Rule kích hoạt trong cửa sổ bước</h4><ul class="plain">{rules}</ul></div>' if rules else '') + '</div>', '', 'tech')
    return panel('Phát hiện theo giai đoạn tấn công', stage_rows(m['stages']), 'bước kiểm thử') + matrix + detail


def pick_run(p, prefer_matched=False):
    runs = p.m['runs']
    chosen = next((r for r in runs if r['id'] == p.q.get('run')), None)
    if chosen or not runs:
        return chosen
    return next((r for r in runs if prefer_matched and r['counts']['det']), runs[0])


def step_list(run):
    rows = []
    for s in run['steps']:
        alerts = f'{len(s["alerts"])} cảnh báo' if s['alerts'] else ''
        mark = pill(s['tier']) if s['tier'] else ('<span class="pill plain">Bước phụ trợ</span>' if s['role'] in ('setup', 'cleanup') else '')
        rows.append(f'<li class="step"><time>{esc(when(s["finished_at"]))}</time><div><strong>{s["index"]}. {esc(s["name"])}</strong>'
                    f'<small>{esc(", ".join(s["techniques"]) or "—")} · {esc(STATE_LABELS.get(s["state"], s["state"]))}</small></div>'
                    f'<span class="muted">{alerts}</span><div>{mark}</div></li>')
    return f'<ol class="timeline">{"".join(rows)}</ol>'


def attacks(p):
    m = p.m
    out = []
    if m['missed']:
        out.append(panel('Bước không thấy cảnh báo', gap_cards(m), f'{len(m["missed"])} bước', 'missed'))
    flt = p.q.get('status', 'all')
    flt = flt if flt in {k for k, _ in FILTERS} else 'all'
    runs = [r for r in m['runs'] if flt == 'all' or r['counts'][flt]]
    try:
        page = max(1, int(p.q.get('p', '1')))
    except ValueError:
        page = 1
    pages = max(1, -(-len(runs) // PAGE_SIZE))
    page = min(page, pages)
    chips = ''.join(f'<a class="chip{" on" if k == flt else ""}" href="{esc(p.url("attacks", "runs", status=k))}">{esc(lbl)}</a>' for k, lbl in FILTERS)
    nav = ''.join(f'<a class="chip{" on" if n == page else ""}" href="{esc(p.url("attacks", "runs", status=flt, p=n))}">{n}</a>' for n in range(1, pages + 1)) if pages > 1 else ''
    rows = ''.join(run_row(p, r) for r in runs[(page - 1) * PAGE_SIZE:page * PAGE_SIZE])
    out.append(panel('Các lần chạy được đánh giá', f'<div class="chips">{chips}</div><div class="scroll"><table>{RUN_HEAD}<tbody>{rows}</tbody></table></div>'
                     + (f'<div class="chips pager">{nav}</div>' if nav else '') + legend(), f'{len(runs)} lần chạy', 'runs'))
    run = pick_run(p)
    if run:
        out.append(panel(run['name'], f'<p class="muted">{esc(when(run["time"]))} · máy {esc(run["agent"] or "—")} · {sum(run["counts"].values())} bước kiểm thử · {run["alerts"]} cảnh báo</p>'
                         + seg_bar(run['counts'], run['name']) + step_list(run) + f'<a href="{esc(p.url("evidence", run=run["id"]))}">Xem bằng chứng →</a> · '
                         f'<a href="/report.html?execution={esc(run["id"])}" target="_blank" rel="noopener noreferrer">Báo cáo phiên ↗</a>', '', 'detail'))
    return ''.join(out)


def rule_text(m, rule_id):
    return m['rule_text'].get(rule_id, '—')


def profile(p, run, step):
    first = min((a['timestamp'] for a in step['alerts'] if a['timestamp']), default='')
    checks = [('Nhật ký thực thi của bước', bool(step['finished_at'])), ('Máy được thử', bool(run['agent'])),
              ('Cảnh báo Wazuh trong cửa sổ của bước', bool(step['alerts'])),
              ('Có rule không phải rule chung', any(not a['generic'] for a in step['alerts']))]
    shown = ''.join(f'<li><i>✓</i>{esc(label)}</li>' for label, ok in checks if ok)
    rule_ids = ', '.join(sorted({a['rule_id'] for a in step['alerts'] if a['rule_id']}))
    body = (f'<div class="profile-head"><div><h4>{esc(step["name"])}</h4><code>MITRE ATT&amp;CK: {esc(", ".join(step["techniques"]) or "—")}</code></div>'
            f'{pill(step["tier"])}</div><p class="muted">{esc(run["name"])} · {esc(when(run["time"]))}</p>'
            f'<dl class="rows"><dt>Thời điểm thực thi</dt><dd>{esc(when(step["finished_at"]))}</dd>'
            + (f'<dt>Cảnh báo đầu tiên trong cửa sổ</dt><dd>{esc(when(first))}</dd>' if first else '')
            + (f'<dt>Rule</dt><dd>{esc(rule_ids)}</dd>' if rule_ids else '')
            + f'</dl><ul class="checks">{shown}</ul><p class="muted">{esc(TIER_HELP[step["tier"]])}</p>')
    return panel('Hồ sơ bước kiểm thử', body, '', 'profile')


def rule_cell(m, step):
    seen = {}
    for a in step['alerts']:
        if a['rule_id']:
            seen[a['rule_id']] = a['generic']
    ordered = sorted(seen, key=lambda r: (seen[r], r))
    return ' '.join(f'<code class="{"dim" if seen[r] else ""}" title="{esc(rule_text(m, r))}">{esc(r)}</code>' for r in ordered[:5]) or '—'


def evidence(p):
    m = p.m
    steps = m['scored_steps']
    if not steps:
        return '<p class="empty">Chưa có bước kiểm thử nào để hiển thị bằng chứng.</p>'
    flt = p.q.get('tier', 'all')
    flt = flt if flt in TIERS else 'all'
    tech = p.q.get('tech', '')
    order = {k: i for i, k in enumerate(TIERS)}
    rows = sorted(((r, s) for r, s in steps if (flt == 'all' or s['tier'] == flt) and (not tech or tech in s['techniques'])),
                  key=lambda rs: (order[rs[1]['tier']], rs[0]['time'], rs[1]['index']), reverse=False)
    counts = {k: sum(1 for _, s in steps if s['tier'] == k) for k in TIERS}
    chips = f'<a class="chip{" on" if flt == "all" else ""}" href="{esc(p.url("evidence", tech=tech))}">Tất cả · {len(steps)}</a>' + ''.join(
        f'<a class="chip{" on" if flt == k else ""}" href="{esc(p.url("evidence", tier=k, tech=tech))}">{esc(TIER_LABELS[k])} · {counts[k]}</a>' for k in TIERS)
    if tech:
        chips += f'<a class="chip on" href="{esc(p.url("evidence", tier=flt if flt != "all" else None))}">Kỹ thuật {esc(tech)} ✕</a>'
    selected = next(((r, s) for r, s in steps if r['id'] == p.q.get('run') and str(s['index']) == p.q.get('step')), None)
    if selected is None:
        selected = next((rs for rs in rows if rs[1]['tier'] == 'det'), rows[0] if rows else steps[0])
    try:
        page = max(1, int(p.q.get('p', '1')))
    except ValueError:
        page = 1
    pages = max(1, -(-len(rows) // PAGE_SIZE))
    page = min(page, pages)
    body = ''.join(
        f'<tr><td><a href="{esc(p.url("evidence", "profile", run=r["id"], step=s["index"], tier=flt if flt != "all" else None, tech=tech, p=page if page > 1 else None))}"><b>{esc(r["name"])}</b></a>'
        f'<br><small>{esc(when(r["time"]))}</small></td><td>{s["index"]}. {esc(s["name"])}</td><td>{esc(", ".join(s["techniques"]) or "—")}</td>'
        f'<td>{pill(s["tier"])}</td><td class="rules">{rule_cell(m, s)}</td></tr>'
        for r, s in rows[(page - 1) * PAGE_SIZE:page * PAGE_SIZE])
    nav = ''.join(f'<a class="chip{" on" if n == page else ""}" href="{esc(p.url("evidence", tier=flt if flt != "all" else None, tech=tech, p=n))}">{n}</a>' for n in range(1, pages + 1)) if pages > 1 else ''
    ledger = panel('Sổ bằng chứng theo bước',
                   '<p class="muted">Mỗi dòng là một bước đã thực thi. Bằng chứng là các cảnh báo Wazuh nằm trong cửa sổ thời gian của bước; mức phát hiện được suy ra từ chính các cảnh báo đó. '
                   'Rule in nhạt là rule chung, rê chuột vào mã rule để xem mô tả.</p>'
                   f'<div class="chips">{chips}</div><div class="scroll"><table><thead><tr><th>Lần chạy</th><th>Bước</th><th>Kỹ thuật</th><th>Mức</th><th>Rule trong cửa sổ</th></tr></thead>'
                   f'<tbody>{body or "<tr><td colspan=5 class=muted>Không có bước nào khớp bộ lọc.</td></tr>"}</tbody></table></div>'
                   + (f'<div class="chips pager">{nav}</div>' if nav else ''), f'{len(rows)} bước', 'ledger')
    run, step = selected
    events = [(x['finished_at'], 'Hành vi', f'Bước {x["index"]}: {x["name"]}') for x in run['steps'] if x['finished_at']]
    events += [(a['timestamp'], 'Cảnh báo', f'Rule {a["rule_id"] or "—"} (bước {x["index"]})') for x in run['steps'] for a in x['alerts'] if a['timestamp']]
    events.sort(key=lambda e: (suite.instant(e[0]) is None, e[0] if suite.instant(e[0]) is None else suite.instant(e[0]).timestamp()))
    timeline = panel('Dòng thời gian của lần chạy', '<ol class="events">' + ''.join(
        f'<li><time>{esc(when(t))}</time><b>{k}</b><span>{esc(txt)}</span></li>' for t, k, txt in events[:60]) + '</ol>') if events else ''
    return profile(p, run, step) + ledger + timeline


def recommendations(p):
    m = p.m
    if not m['recs'] and not m['tech_recs']:
        return '<p class="empty">Các lần chạy đã tổng hợp chưa phát sinh khuyến nghị nào.</p>'
    lvl = {'Cao': 'bad', 'Trung bình': 'warn', 'Thấp': 'plain'}
    general = ''.join(f'<tr><td><span class="pill {lvl[r["level"]]}">{esc(r["level"])}</span></td><td><b>{esc(r["problem"])}</b></td>'
                      f'<td>{esc(r["evidence"])}</td><td>{esc(r["action"])}</td><td>{esc(r["scope"])}</td></tr>' for r in m['recs'])
    tech = ''.join(f'<tr><td><span class="pill {lvl[r["level"]]}">{esc(r["level"])}</span></td><td><a href="{esc(p.url("evidence", "ledger", tech=r["technique"]))}"><b>{esc(r["technique"])}</b></a>'
                   f'<br><small>{r["steps"]} bước</small></td><td>{esc("; ".join(r["names"]))}</td>'
                   f'<td>{pill(r["cat"])}<br>' + ' '.join(f'<code class="{"dim" if x in GENERIC_IDS else ""}">{esc(x)}</code>' for x in r['rules']) + f'</td>'
                   f'<td>{esc(r["source"])}</td><td>{esc(r["idea"])}</td></tr>' for r in m['tech_recs'])
    out = [panel('Vấn đề và khuyến nghị chung', f'<div class="scroll"><table><thead><tr><th>Mức</th><th>Vấn đề</th><th>Số liệu</th><th>Khuyến nghị</th><th>Phạm vi</th></tr></thead><tbody>{general}</tbody></table></div>',
                 f'{len(m["recs"])} mục')]
    if tech:
        out.append(panel('Khuyến nghị theo kỹ thuật', '<p class="muted">Các kỹ thuật chưa có cảnh báo khớp mã ATT&amp;CK, xếp theo mức độ cần xử lý. Nguồn dữ liệu và loại rule là gợi ý chung theo họ kỹ thuật, cần kỹ thuật viên xác nhận với môi trường thực tế.</p>'
                         f'<div class="scroll"><table><thead><tr><th>Mức</th><th>Kỹ thuật</th><th>Hành vi đã thử</th><th>Hiện trạng</th><th>Nguồn dữ liệu nên bật</th><th>Rule nên bổ sung</th></tr></thead><tbody>{tech}</tbody></table></div>',
                         f'{len(m["tech_recs"])} kỹ thuật'))
    return ''.join(out)


RENDER = {'overview': overview, 'coverage': coverage, 'attacks': attacks, 'evidence': evidence, 'recommendations': recommendations}
PAGE_IDS = tuple(RENDER)


def render_page(data, page='overview', query=None):
    if page not in RENDER:
        raise ValueError('Unknown page')
    query = query or {}
    p = Page(model(data, parse_window(query)), query, data)
    return shell(p, page, RENDER[page](p))
