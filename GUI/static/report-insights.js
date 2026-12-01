(function () {
  'use strict';
  const $ = id => document.getElementById(id);
  const n = (tag, text, cls) => { const el = document.createElement(tag); if (text !== undefined) el.textContent = text; if (cls) el.className = cls; return el; };
  const panel = n('details', undefined, 'insight-panel'); panel.id = 'rule-insights';
  const status = n('p'), content = n('div');
  panel.append(n('summary','Chi tiết rule và đối chiếu MITRE ATT&CK'), status, content);
  $('rule-insights-anchor').replaceWith(panel);
  function table(headers, rows) {
    const wrap = n('div', undefined, 'table-wrap'), t = n('table'), head = n('thead'), tr = n('tr');
    headers.forEach(h => tr.append(n('th', h))); head.append(tr); t.append(head);
    const body = n('tbody');
    rows.forEach(values => { const row = n('tr'); values.forEach(value => row.append(n('td', String(value ?? 'Chưa xác minh')))); body.append(row); });
    if (!rows.length) { const row = n('tr'), cell = n('td', 'Chưa có dữ liệu phù hợp trong phiên.'); cell.colSpan = headers.length; row.append(cell); body.append(row); }
    t.append(body); wrap.append(t); return wrap;
  }
  const join = values => values?.length ? values.join(', ') : 'Chưa có';
  const states = {enabled:'Được bật',disabled:'Bị tắt',unknown:'Chưa xác minh',not_in_snapshot:'Không thấy trong snapshot hiện tại'};
  const labels = {
    detected:'Phát hiện phù hợp', no_detection_observed:'Không quan sát thấy phát hiện',
    not_evaluable:'Chưa đủ dữ liệu để kết luận', excluded_failed:'Loại trừ: thực thi thất bại',
    excluded_unrun:'Loại trừ: chưa chạy'
  };
  const outcomeKeys = ['detected','no_detection_observed','not_evaluable'];
  const isCount = value => Number.isSafeInteger(value) && value >= 0;
  const count = value => isCount(value) ? value.toLocaleString('vi-VN') : 'Chưa xác minh';

  function evaluation(r) {
    const e = r.behavior_tracking?.evaluation, verdict = $('verdict'), chart = $('evaluation-distribution'), improvements = $('evaluation-improvements');
    chart.replaceChildren(); if (improvements) improvements.replaceChildren();
    if (!e) {
      verdict.replaceChildren(n('p','Báo cáo đã lưu chưa có kết quả đánh giá phát hiện theo bước.'));
      improvements.append(n('p','Chưa có đề xuất cải thiện trong báo cáo đã lưu.'));
      return;
    }
    const excludedFailed = isCount(e.excluded_failed) ? e.excluded_failed : null;
    const excludedUnrun = isCount(e.excluded_unrun) ? e.excluded_unrun : null;
    const exclLine = `Không tính vào kết quả: ${count(excludedFailed)} thao tác thực thi thất bại và ${count(excludedUnrun)} thao tác chưa chạy. Không tính bước chuẩn bị, dọn dẹp hoặc chưa phân loại.`;
    const revLine = r.evaluation_revision?.criteria_version || e.criteria_version ? ' · Có phiên bản quy tắc để đối chiếu.' : '';
    const targetCount = isCount(e.eligible) ? e.eligible : null;
    const rawEvaluated = isCount(e.evaluated) && targetCount !== null && e.evaluated <= targetCount ? e.evaluated : null;
    const reviewerConfirmed = r.assessment?.reviewer_confirmed === true || r.assessment?.status === 'confirmed' || Boolean(r.assessment_revision?.reviewer);
    const confirmedCount = reviewerConfirmed ? rawEvaluated : 0;
    const summary = `Mục tiêu kiểm thử: ${count(targetCount)} · Đã xác nhận: ${reviewerConfirmed ? count(rawEvaluated) : '0'} / ${count(targetCount)}`;
    const state = targetCount === null ? 'Chưa xác minh số mục tiêu.'
      : targetCount === 0 ? 'Chưa có mục tiêu kiểm thử được khai báo.'
      : !reviewerConfirmed ? 'Chờ người đánh giá xác nhận; đối chiếu bằng chứng từng mục tiêu.'
      : rawEvaluated === null ? 'Chưa xác minh số mục tiêu đã xác nhận.'
      : rawEvaluated === 0 ? 'Chờ xác nhận kết quả; đối chiếu bằng chứng từng mục tiêu.'
      : rawEvaluated < targetCount ? `Đã xác nhận một phần; còn ${count(targetCount - rawEvaluated)} mục tiêu chờ đối chiếu.`
      : 'Đã có kết luận cho toàn bộ mục tiêu kiểm thử.';
    const action = n('p', state + (revLine ? revLine : ''));
    action.className = 'evaluation-state';
    verdict.replaceChildren(n('strong', summary), action,
      n('p', exclLine));
    const values = outcomeKeys.map(key => e.distribution?.[key]);
    const confirmedKeys = ['detected', 'no_detection_observed'];
    const confirmedValues = confirmedKeys.map(key => e.distribution?.[key]);
    const pending = isCount(e.distribution?.not_evaluable) ? e.distribution.not_evaluable : null;
    const completion = r.expected_reality?.execution_completion || {};
    const completed = isCount(completion.numerator) ? completion.numerator : null;
    const planned = isCount(completion.denominator) ? completion.denominator : null;
    const overview = n('div', undefined, 'evaluation-overview');
    const metrics = [
      ['Thao tác trong kế hoạch', planned],
      ['Thao tác đã chạy xong', completed],
      ['Thao tác được đánh giá', isCount(e.eligible) ? e.eligible : null],
      ['Đã thấy phát hiện đúng', isCount(e.distribution?.detected) ? e.distribution.detected : null],
      ['Chưa đủ dữ liệu', isCount(e.distribution?.not_evaluable) ? e.distribution.not_evaluable : null],
      ['Không tính', excludedFailed !== null && excludedUnrun !== null ? excludedFailed + excludedUnrun : null]
    ];
    const metricGrid = n('div', undefined, 'evaluation-metrics');
    for (const [title, value] of metrics) {
      const card = n('div', undefined, 'evaluation-metric');
      card.append(n('span', title), n('strong', value === null ? 'Chưa có' : count(value)));
      metricGrid.append(card);
    }
    overview.append(metricGrid);
    if (planned !== null && completed !== null && planned > 0) {
      const ring = n('div', undefined, 'completion-ring');
      ring.style.setProperty ? ring.style.setProperty('--ring-value', `${Math.min(100, completed / planned * 100)}%`) : ring.style['--ring-value'] = `${Math.min(100, completed / planned * 100)}%`;
      ring.setAttribute('role', 'img');
      ring.setAttribute('aria-label', `${completed} trên ${planned} thao tác đã chạy xong`);
      const inner = n('div', undefined, 'completion-ring-inner');
      inner.append(n('strong', `${Math.round(completed / planned * 100)}%`), n('small', 'đã chạy xong'));
      ring.append(inner);
      const ringWrap = n('div', undefined, 'evaluation-ring-wrap');
      ringWrap.append(ring);
      overview.append(ringWrap);
    }
    chart.append(overview);
    if (reviewerConfirmed && rawEvaluated !== null && rawEvaluated > 0 && confirmedValues.every(isCount) && confirmedValues.reduce((a,b) => a + b, 0) === rawEvaluated) {
      const figure = n('figure', undefined, 'detection-chart');
      const socRing = n('div', undefined, 'soc-ring');
      const confirmed = rawEvaluated;
      const detectedPct = confirmed ? e.distribution.detected / confirmed * 100 : 0;
      socRing.style.setProperty ? socRing.style.setProperty('--soc-value', `${detectedPct}%`) : socRing.style['--soc-value'] = `${detectedPct}%`;
      socRing.setAttribute('role', 'img');
      socRing.setAttribute('aria-label', `${count(e.distribution.detected)} trên ${count(confirmed)} mục tiêu đã xác nhận có phát hiện đúng hành vi`);
      const socInner = n('div', undefined, 'soc-ring-inner');
      socInner.append(n('strong', `${count(e.distribution.detected)}/${count(confirmed)}`), n('small', 'đã xác nhận'));
      socRing.append(socInner);
      figure.append(socRing);
      const t = n('table'), caption = n('caption','Kết quả các thao tác chính · Đơn vị: thao tác'), header = n('thead'), head = n('tr'), body = n('tbody');
      for (const text of ['Kết quả','Số thao tác']) { const th = n('th',text); th.scope = 'col'; head.append(th); }
      header.append(head); t.append(caption,header,body);
      for (const [i,key] of confirmedKeys.entries()) {
        const value = confirmedValues[i], tr = n('tr'), label = n('th', labels[key]), cell = n('td', count(value));
        label.scope = 'row';
        if (confirmed) {
          const track = n('span', undefined, 'detection-track'), bar = n('span', undefined, 'detection-bar');
          track.setAttribute('aria-hidden','true'); bar.style.width = `${100 * value / confirmed}%`; track.append(bar);
          cell.append(track);
          const tip = n('span', `${count(value)} / ${count(confirmed)} mục tiêu đã xác nhận`, 'detection-tip');
          tip.setAttribute('aria-hidden','true'); cell.append(tip); cell.setAttribute('aria-label', tip.textContent);
        }
        tr.append(label,cell); body.append(tr);
      }
      figure.append(t); chart.append(figure);
    } else chart.append(n('p','Chưa đủ dữ liệu nhất quán để vẽ phân bố.'));
    if (pending !== null && pending > 0) chart.append(n('p', `Còn ${count(pending)} mục tiêu chờ xác nhận; chưa tính vào tỷ lệ detection.`, 'chart-note'));
    chart.append(n('p','Tỷ lệ vòng tròn chỉ tính mục tiêu đã được xác nhận. Mục tiêu chưa đủ căn cứ vẫn chờ đối chiếu, không tính là bỏ sót.','chart-note'));
    if (improvements) {
      if (!e.improvements?.length) {
        const doneAll = isCount(e.eligible) && e.eligible > 0 && e.distribution?.detected === e.eligible;
        improvements.append(n('p', doneAll ? 'Tất cả thao tác đủ điều kiện đều khớp quy tắc phát hiện; cần xem chi tiết bằng chứng trước khi kết luận độ bao phủ.' : 'Chưa có đề xuất cụ thể từ dữ liệu của phiên.'));
      }
      for (const item of e.improvements || []) {
        const section = n('section', undefined, 'recommendation');
        section.append(n('h3', item.title));
        for (const [label,key] of [['Tác động','impact'],['Hành động','action'],['Kiểm chứng','verify']]) {
          const p = n('p'); p.append(n('strong', label + ': '), document.createTextNode(item[key] || 'Chưa có thông tin')); section.append(p);
        }
        improvements.append(section);
      }
    }
  }

  const trackingPanel = $('behavior-tracking');
  const executionStates = {
    failed:'Thực thi thất bại', error:'Lỗi thực thi', not_run:'Chưa chạy', pending:'Đang chờ', running:'Đang chạy'
  };
  const reasons = {
    no_reviewed_criteria:'Cần đối chiếu tiêu chí đã được rà soát với bằng chứng của bước.',
    insufficient_telemetry:'Cần đối chiếu nguồn log, danh tính và cửa sổ thu thập.',
    fixture_rule_matched:'Cảnh báo trong dữ liệu mẫu phù hợp với tiêu chí đã ghim.',
    fixture_source_observed_without_rule:'Đã thấy sự kiện gốc trong dữ liệu mẫu; chưa thấy cảnh báo phù hợp.',
    semantic_rule_matched:'Đã ghi nhận cảnh báo phù hợp tiêu chí phát hiện.',
    process_telemetry_observed_without_detection_rule:'Đã có log tiến trình tại Wazuh; chưa kích hoạt rule phát hiện hành vi.',
    web_telemetry_observed_without_detection_rule:'Đã có log web; chưa kích hoạt rule phát hiện tấn công web.',
    file_telemetry_observed_without_detection_rule:'Đã có log thao tác file; chưa kích hoạt rule phát hiện.',
    network_telemetry_observed_without_detection_rule:'Đã có log kết nối mạng; chưa kích hoạt rule phát hiện.',
    missing_web_telemetry_in_window:'Đã ghi nhận tiến trình thực thi hoặc lệnh đã chạy; chưa có bằng chứng web/Apache trong cửa sổ phiên.',
    missing_file_telemetry_in_window:'Chưa có sự kiện thao tác file từ Sysmon hoặc FIM trong cửa sổ phiên.',
    missing_network_telemetry_in_window:'Chưa có sự kiện kết nối mạng Sysmon Event ID 3 trong cửa sổ phiên.',
    missing_process_telemetry:'Chưa có sự kiện tiến trình hoặc PowerShell cho bước này.',
    identity_unverified:'Chưa xác minh danh tính agent tại thời điểm phiên.',
    ambiguous_detection_alert:'Có cảnh báo ứng viên trong cửa sổ nhưng chưa gắn duy nhất vào bước.',
    unresolved_fixture_alert:'Có cảnh báo ứng viên nhưng chưa đủ thông tin để gắn duy nhất vào bước.',
    source_revision_mismatch:'Mã nguồn ability khác phiên bản đã ghim trong tiêu chí.',
    collector_error:'Quá trình thu thập telemetry gặp lỗi.',
    collection_incomplete:'Thu thập telemetry chưa hoàn tất.',
    query_truncated:'Kết quả truy vấn bị cắt do vượt giới hạn.',
    ingest_pending:'Đang chờ đồng bộ log vào indexer.',
    missing_process_telemetry_in_window:'Chưa thấy log tiến trình trong cửa sổ thu thập đầy đủ.',
    missing_process_telemetry:'Chưa có log tiến trình cho thao tác này.'
  };
  let trackingExecution;
  function tracking(r) {
    const data=r.behavior_tracking||{}, rows=data.rows||[];
    if (!trackingPanel) return;
    const traces = new Map((data.evaluation?.rows || []).map(trace => [trace.index,trace]));
    const expanded = new Set(trackingExecution === r.execution_id ? [...trackingPanel.querySelectorAll('details[open]')].map(d => d.dataset.disclosure) : []);
    trackingExecution = r.execution_id;
    if (!trackingPanel) return;
    trackingPanel.replaceChildren(n('h3','Kết quả theo hành vi'));
    const roles={test:'Kiểm thử',setup:'Chuẩn bị',cleanup:'Dọn dẹp',unclassified:'Bước chưa phân loại'};
    function rowTable(items){
      const wrap=n('div',undefined,'table-wrap'),t=n('table'),head=n('thead'),hr=n('tr'),body=n('tbody');
      for (const heading of ['Mục tiêu/hành vi','Thực thi được xác minh','Kết quả SOC','Thiếu gì / việc tiếp theo']) {
        const th=n('th',heading); th.scope='col'; hr.append(th);
      }
      head.append(hr);t.append(head,body);
      for(const item of items){
        const tr=n('tr'),label=n('th', item.name || `Bước ${item.index}`),details=n('details');
        label.scope='row';
        details.dataset.disclosure=`step-${item.index}`; details.open=expanded.has(details.dataset.disclosure);
        details.append(n('summary','Nguồn và bằng chứng'),n('p',`${roles[item.role] || roles.unclassified}${item.techniques?.length?' · '+item.techniques.join(', '):''}`));
        details.append(n('p','Mã liên kết phiên: '+(item.link_id||'—')));
        const observation = item.observed_signals?.join(' · ') || item.observation_label;
        if (observation) details.append(n('p', observation));
        details.append(n('p', `Bản ghi: ${count(item.linked_documents)} · Cảnh báo: ${count(item.linked_alerts)} · Rule: ${join(item.rule_ids)}`));
        for(const e of item.evidence||[])details.append(n('p',`${e.rule_id?'Rule '+e.rule_id:'Bản ghi'} · ${e.method || '—'} · ${e.index}/${e.document_id}`));
        const state = item.command_success === true ? 'Lệnh hoàn tất' : item.command_success === false ? (executionStates[item.command_status] || 'Lệnh không thành công') : executionStates[item.command_status] || 'Chưa xác minh trạng thái lệnh';
        const execution=n('td',state);
        execution.append(n('small', ({endpoint_reported:'Endpoint báo đã thực hiện',corroborated:'Hành vi đã đối chiếu độc lập'})[item.behavior_status] || 'Hành vi chưa được kiểm chứng'));
        const trace = traces.get(item.index);
        const excluded = item.command_success === false ? (['failed','error','completed'].includes(item.command_status) ? 'excluded_failed' : 'excluded_unrun') : null;
        const outcomeKey = excluded || trace?.status || item.detection_status;
        const reason = excluded ? 'Không tính bước này vào mẫu số.' : trace?.reason || item.detection_reason;
        const outcome = n('td', !data.evaluation ? 'Chưa có đánh giá' : item.role !== 'test' ? 'Ngoài phạm vi đánh giá' : labels[outcomeKey] || 'Chưa đủ điều kiện đánh giá');
        const next = n('td', !data.evaluation ? 'Chưa có đánh giá trong báo cáo đã lưu' : item.role !== 'test' ? '—' : reasons[reason] || reason || '—');
        next.append(details);
        tr.append(label,execution,outcome,next); body.append(tr);
      }
      wrap.append(t);return wrap;
    }
    const tests=rows.filter(x=>x.role==='test'),other=rows.filter(x=>x.role!=='test');
    if(tests.length)trackingPanel.append(rowTable(tests));
    else trackingPanel.append(n('p','Báo cáo đã lưu không có thao tác chính được phân loại để đối chiếu.'));
    if(other.length){const detail=n('details',undefined,'mapping-support');detail.dataset.disclosure='support';detail.open=expanded.has('support');detail.append(n('summary',`Chuẩn bị, dọn dẹp và bước chưa phân loại (${other.length})`),rowTable(other));trackingPanel.append(detail);}
  }

  function render(r) {
    evaluation(r); tracking(r);
    content.replaceChildren();
    const i = r.insights || {}, inventory = i.inventory || {};
    const checkedAt = inventory.checked_at && Number.isFinite(Date.parse(inventory.checked_at))
      ? new Date(inventory.checked_at).toLocaleString('vi-VN', { timeZone: 'Asia/Ho_Chi_Minh' })
      : null;
    const inventoryState = {complete:'đã đọc đủ',partial:'chưa đầy đủ',unavailable:'không đọc được'}[inventory.status] || 'chưa kiểm tra';
    const inventoryError = {rules_partial_response:'phản hồi danh mục chưa đầy đủ',read_endpoint_refused:'endpoint không cho phép đọc'}[inventory.error] || (inventory.error ? 'có lỗi khi đọc danh mục' : '');
    const inventoryCount = Number.isSafeInteger(inventory.total) ? count(inventory.total) : 'chưa xác minh';
    status.textContent = `Danh mục rule: ${inventoryState}${checkedAt ? ` · ${checkedAt}` : ''} · ${inventoryCount} rule${inventoryError ? ' · ' + inventoryError : ''}`;
    content.append(n('p', i.inventory_scope || 'Cấu hình hiện tại không chứng minh cấu hình tại thời điểm phiên lịch sử.', 'insight-note'));
    content.append(n('h3', 'Rule đề nghị rà soát'));
    const recommendations = [];
    for (const row of i.steps || []) {
      for (const id of row.window_matching_rule_ids || []) recommendations.push(`${id} · Đối chiếu định danh, thời điểm và nội dung log trước khi gắn với bước.`);
      if (row.enabled_candidates?.length && !row.observed_rule_ids?.length) for (const id of row.enabled_candidates) recommendations.push(`${id} · Kiểm tra điều kiện rule và nguồn log; chưa kết luận bỏ sót.`);
      if (!row.enabled_candidates?.length && row.techniques?.length) recommendations.push(`${row.techniques.join(', ')} · Cần bổ sung rule phù hợp và kiểm chứng bằng mẫu hành vi/mẫu hợp lệ.`);
    }
    const uniqueRecommendations = [...new Set(recommendations)];
    content.append(table(['Rule / kỹ thuật cần rà soát','Việc cần làm'], uniqueRecommendations.map(item => {
      const split = item.indexOf(' · '); return [item.slice(0, split), item.slice(split + 3)];
    })));
    content.append(n('p', i.missing_rule_claim || 'Chỉ liệt kê rule cần rà soát từ dữ liệu phiên; không suy ra bỏ sót chỉ vì chưa thấy cảnh báo.', 'insight-note'));
  }
  window.addEventListener('soc-report', event => render(event.detail));
  if (window.SOCReportSnapshot) render(window.SOCReportSnapshot);
})();
