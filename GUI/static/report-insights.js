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
  const isCount = value => Number.isSafeInteger(value) && value >= 0;
  const count = value => isCount(value) ? value.toLocaleString('vi-VN') : 'Chưa xác minh';

  function evaluation(r) {
    const e = r.behavior_tracking?.evaluation, verdict = $('verdict'), chart = $('evaluation-distribution'), improvements = $('evaluation-improvements');
    chart.replaceChildren(); if (improvements) improvements.replaceChildren();
    if (!e) {
      verdict.replaceChildren(n('p','Báo cáo đã lưu chưa có kết quả đánh giá phát hiện theo bước.'));
      if (improvements) improvements.append(n('p','Chưa có đề xuất cải thiện trong báo cáo đã lưu.'));
      return;
    }
    const excludedFailed = isCount(e.excluded_failed) ? e.excluded_failed : null;
    const excludedUnrun = isCount(e.excluded_unrun) ? e.excluded_unrun : null;
    const exclLine = `Không tính vào kết quả: ${count(excludedFailed)} thao tác thực thi thất bại và ${count(excludedUnrun)} thao tác chưa chạy. Không tính bước chuẩn bị, dọn dẹp hoặc chưa phân loại.`;
    const revLine = r.evaluation_revision?.criteria_version || e.criteria_version ? ' · Có phiên bản quy tắc để đối chiếu.' : '';
    const targetCount = isCount(e.eligible) ? e.eligible : null;
    const rawEvaluated = isCount(e.evaluated) && targetCount !== null && e.evaluated <= targetCount ? e.evaluated : null;
    const reviewerConfirmed = r.assessment?.reviewer_confirmed === true || r.assessment?.status === 'confirmed' || Boolean(r.assessment_revision?.reviewer);
    const summary = `Mục tiêu kiểm thử: ${count(targetCount)}`;
    const state = targetCount === null ? 'Chưa xác minh số mục tiêu.'
      : targetCount === 0 ? 'Chưa có mục tiêu kiểm thử được khai báo.'
      : !reviewerConfirmed ? 'Chờ người đánh giá xác nhận; đối chiếu bằng chứng từng mục tiêu.'
      : rawEvaluated === null ? 'Chưa xác minh số mục tiêu đã xác nhận.'
      : rawEvaluated === 0 ? 'Chờ xác nhận kết quả; đối chiếu bằng chứng từng mục tiêu.'
      : rawEvaluated < targetCount ? `Đã xác nhận một phần; còn ${count(targetCount - rawEvaluated)} mục tiêu chờ đối chiếu.`
      : 'Đã có kết luận cho toàn bộ mục tiêu kiểm thử.';
    const observed = window.SOCAlertMapping?.model(r);
    const action = n('p', state + revLine);
    action.className = 'evaluation-state';
    verdict.replaceChildren(n('strong', summary), action);
    if (observed?.matches.length) verdict.append(n('p', `Đã ghi nhận ${observed.matches.length} cảnh báo khớp mã ATT&CK mục tiêu.`));
    if (excludedFailed > 0 || excludedUnrun > 0) verdict.append(n('p', exclLine));
    const confirmedKeys = ['detected', 'no_detection_observed'];
    const confirmedValues = confirmedKeys.map(key => e.distribution?.[key]);
    const completion = r.expected_reality?.execution_completion || {};
    const completed = isCount(completion.numerator) ? completion.numerator : null;
    const planned = isCount(completion.denominator) ? completion.denominator : null;
    const overview = n('div', undefined, 'evaluation-overview');
    const metrics = [
      ['Thao tác trong kế hoạch', planned],
      ['Thao tác đã chạy xong', completed],
      ['Mục tiêu kiểm thử SOC', targetCount]
    ];
    if (reviewerConfirmed && rawEvaluated !== null && rawEvaluated > 0) {
      metrics.push(['Mục tiêu đã có kết luận', rawEvaluated]);
      metrics.push(['Mục tiêu có phát hiện phù hợp', isCount(e.distribution?.detected) ? e.distribution.detected : null]);
    }
    if (excludedFailed > 0 || excludedUnrun > 0) {
      metrics.push(['Mục tiêu chưa chạy hoặc chạy lỗi', excludedFailed + excludedUnrun]);
    }
    const metricGrid = n('div', undefined, 'evaluation-metrics');
    for (const [title, value] of metrics) {
      const card = n('div', undefined, 'evaluation-metric');
      card.append(n('span', title), n('strong', value === null ? 'Chưa có' : count(value)));
      metricGrid.append(card);
    }
    overview.append(metricGrid);
    if (completed > 0 && planned >= completed) {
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
      if (e.distribution.detected > 0) figure.append(socRing);
      const t = n('table'), caption = n('caption','Kết quả các thao tác chính · Đơn vị: thao tác'), header = n('thead'), head = n('tr'), body = n('tbody');
      for (const text of ['Kết quả','Số thao tác']) { const th = n('th',text); th.scope = 'col'; head.append(th); }
      header.append(head); t.append(caption,header,body);
      for (const [i,key] of confirmedKeys.entries()) {
        const value = confirmedValues[i], tr = n('tr'), label = n('th', labels[key]), cell = n('td', count(value));
        label.scope = 'row';
        if (value > 0) {
          const track = n('span', undefined, 'detection-track'), bar = n('span', undefined, 'detection-bar');
          track.setAttribute('aria-hidden','true'); bar.style.width = `${100 * value / confirmed}%`; track.append(bar);
          cell.append(track);
          const tip = n('span', `${count(value)} / ${count(confirmed)} mục tiêu đã xác nhận`, 'detection-tip');
          tip.setAttribute('aria-hidden','true'); cell.append(tip); cell.setAttribute('aria-label', tip.textContent);
        }
        tr.append(label,cell); body.append(tr);
      }
      figure.append(t); chart.append(figure);
    }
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
        const mapped = window.SOCAlertMapping?.model(r).techniques.filter(t=>t.steps.some(s=>s.index===item.index)) || [];
        const observed = mapped.flatMap(t=>t.linked.filter(e=>e.correlation.step_index===item.index));
        if(observed.length){
          const ruleIds = [...new Set(observed.map(e=>e.rule.id))].join(', ');
          next.append(n('p','Cảnh báo khớp ATT&CK đã gắn với bước · Rule '+ruleIds));
        }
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

(function (root) {
  'use strict';
  const uniq = a => [...new Set(a)];
  const ids = a => uniq((Array.isArray(a) ? a : []).filter(x => typeof x === 'string' && /^T\d{4}(\.\d{3})?$/.test(x)));
  const key = e => JSON.stringify([e.index, e.document_id]);
  const time = s => typeof s === 'string' ? Date.parse(s) : NaN;
  function model(report) {
    const c = report.collection || {}, trusted = c.identity_policy?.verified === true;
    const fixture = c.fixture === true;
    // Role classification and command success are separate from observed ATT&CK alerts.
    const rows = (report.behavior_tracking?.rows || []).filter(x =>
      !['setup','cleanup'].includes(x.role) && ids(x.techniques).length);
    const completed = rows.filter(x => x.command_success === true);
    const executed = rows.filter(x => x.command_success === true ||
      (x.link_id && Number.isFinite(time(x.started_at))));
    const targetIds = uniq(executed.flatMap(x => ids(x.techniques))).sort();
    const start = time(c.window?.start), end = time(c.window?.end);
    const expectedAgent = c.identity?.id || report.identity?.id;
    const expectedIp = report.target?.ip;
    // Count indexed alerts only within the verified report scope. Never promote
    // host/time or matching ATT&CK metadata to unique step correlation.
    const alerts = [...new Map((report.evidence || []).filter(e => {
      const at = time(e.timestamp), corr = e.correlation || {};
      return trusted && !fixture && !e.test_marker && e.index?.startsWith('wazuh-alerts-') &&
        e.document_id && e.rule?.id && e.agent?.id && expectedIp && e.agent?.ip === expectedIp &&
        (!expectedAgent || e.agent.id === expectedAgent) && corr.explicit_conflict !== true &&
        Number.isFinite(start) && Number.isFinite(end) && at >= start && at <= end;
    }).map(e => [key(e), e])).values()];
    const matches = alerts.filter(e => ids(e.rule.mitre_ids).some(id => targetIds.includes(id)));
    const techniques = targetIds.map(id => {
      const steps = executed.filter(x => ids(x.techniques).includes(id));
      const events = matches.filter(e => ids(e.rule.mitre_ids).includes(id));
      const linked = events.filter(e => e.correlation?.ambiguous === false && steps.some(s =>
        s.index === e.correlation.step_index && (s.evidence || []).some(ref => key(ref) === key(e))));
      const linkedKeys = new Set(linked.map(key));
      const rules = uniq(events.map(e => String(e.rule.id))).map(ruleId => {
        const refs = events.filter(e => String(e.rule.id) === ruleId);
        return {id:ruleId, name:refs[0].rule.description || '', count:refs.length, linked:refs.filter(e => linkedKeys.has(key(e))).length, refs};
      });
      return {id, steps, events, linked, rules, pending:events.length-linked.length};
    });
    const linkedKeys = new Set(techniques.flatMap(t => t.linked.map(key)));
    const evaluation = report.behavior_tracking?.evaluation || {};
    const traces = new Map((evaluation.rows || []).map(x => [x.index,x]));
    // Preserve the stronger verdict only when the stored evaluator supplies
    // reviewed criteria AND actual uniquely linked alert references.
    const confirmed = completed.filter(row => {
      const tr = traces.get(row.index);
      return row.role === 'test' && !fixture && tr?.status === 'detected' && tr.reason === 'semantic_rule_matched' && tr.criterion &&
        (tr.evidence || []).some(ref => alerts.some(e => key(e) === key(ref) &&
          e.correlation?.ambiguous === false && e.correlation.step_index === row.index));
    });
    return {version:'observed_attack_alerts_v1', rows, completed, executed, techniques, alerts, matches,
      ruleCount:uniq(matches.map(e => String(e.rule.id))).length,
      techniqueCount:techniques.filter(t => t.events.length).length,
      linkedCount:linkedKeys.size, pendingCount:matches.length-linkedKeys.size,
      confirmedCount:confirmed.length, trusted, fixture,
      partial:c.status !== 'complete' || c.truncated === true || c.ingest_pending === true || Boolean(c.error)};
  }
  if (typeof module !== 'undefined' && module.exports) module.exports = {model};
  root.SOCAlertMapping = {model};
  if (!root.document) return;
  const n = (tag,text,cls) => {const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e;};
  const panel = document.getElementById('attack-mapping');
  if (!panel) return;

  function verificationPipeline(d) {
    const section = n('section', undefined, 'detection-pipeline');
    section.append(n('h3', 'Tiến trình đối chiếu theo kỹ thuật'),
      n('p', 'Theo dõi các kỹ thuật có dấu vết thực thi. Cảnh báo khớp mã, liên kết với bước và kết luận phát hiện theo tiêu chí là các kết quả riêng.', 'muted'));
    for (const t of d.techniques) {
      const article = n('article', undefined, 'detection-pipeline-row');
      const link = n('a', t.id);
      link.href = 'https://attack.mitre.org/techniques/' + t.id.replace('.', '/') + '/';
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      const title = n('h4');
      title.append(link);
      article.append(title, n('p', uniq(t.steps.map(step => step.name).filter(Boolean)).join(' · ') || 'Kỹ thuật mục tiêu', 'muted'));
      const detection = t.events.length
        ? [`${t.events.length} cảnh báo khớp mã`, 'complete']
        : [d.fixture ? 'Dữ liệu minh họa' : !d.trusted ? 'Chờ xác minh nguồn'
          : d.partial ? 'Đang chờ dữ liệu phiên' : 'Chưa quan sát cảnh báo khớp', 'pending'];
      const verification = t.pending
        ? [t.linked.length ? `${t.linked.length}/${t.events.length} đã gắn bước` : 'Chờ đối chiếu với bước', 'pending']
        : t.linked.length ? ['Đã đối chiếu với bước', 'complete'] : ['Chờ cảnh báo phù hợp', 'idle'];
      const track = n('ol', undefined, 'detection-pipeline-track');
      for (const [label, [value,state]] of [
        ['Ánh xạ ATT&CK', ['Có trong kế hoạch', 'complete']],
        ['Ghi nhận cảnh báo', detection],
        ['Xác minh liên kết', verification]
      ]) {
        const mark = n('li', undefined, 'detection-pipeline-mark');
        mark.dataset.state = state;
        const icon = n('span', {complete:'✓',pending:'◷',idle:'–'}[state], 'detection-pipeline-icon');
        icon.setAttribute('aria-hidden', 'true');
        mark.append(icon, n('strong', label), n('small', value));
        track.append(mark);
      }
      article.append(track);
      if (t.pending) article.append(n('p', 'Đối chiếu định danh tiến trình, marker hoặc mốc thời gian đã lưu.', 'muted'));
      section.append(article);
    }
    return section;
  }

  function render(report) {
    const d=model(report);
    const evidenceOpen = panel.querySelector('.mapping-evidence')?.open || false;
    const openTechniques = new Set([...panel.querySelectorAll('.mapping-alert-details')]
      .filter(details => details.open).map(details => details.dataset.technique));
    panel.replaceChildren(n('h2','Cảnh báo SOC theo mục tiêu ATT&CK'));
    let title = d.matches.length ? `Wazuh đã phát ${d.matches.length} cảnh báo có mã ATT&CK khớp mục tiêu kiểm thử.`
      : d.alerts.length ? `Đã nhận ${d.alerts.length} cảnh báo Wazuh; chưa thấy mã ATT&CK khớp mục tiêu trong dữ liệu phiên.`
      : 'Chưa có cảnh báo Wazuh đủ thông tin để đối chiếu trong báo cáo này.';
    if(!d.trusted) title='Cần xác minh danh tính nguồn trước khi tổng hợp cảnh báo.';
    if(d.fixture) title='Dữ liệu mô phỏng — không tính vào kết quả SOC thực tế.';
    panel.append(n('p',title,'mapping-conclusion'));
    if(d.partial)panel.append(n('p','Số liệu tạm thời: thu thập chưa hoàn tất hoặc còn giới hạn dữ liệu.','mapping-conclusion'));
    if(d.confirmedCount)panel.append(n('p',`${d.confirmedCount} hành vi đã có bằng chứng đáp ứng tiêu chí phát hiện.`));
    if(d.techniques.length)panel.append(verificationPipeline(d));
    const cards=n('div',undefined,'mapping-metrics');
    for(const [label,value] of [
      ['Cảnh báo khớp mã ATT&CK',d.matches.length],
      ['Rule khớp đã kích hoạt',d.ruleCount],
      ['Kỹ thuật có cảnh báo khớp',d.techniques.length ? `${d.techniqueCount}/${d.techniques.length}` : '—']
    ]){const card=n('div');card.append(n('small',label),n('strong',d.trusted&&!d.fixture?String(value):'—'));cards.append(card);}
    panel.append(cards);
    const totals=[d.linkedCount ? d.linkedCount+' cảnh báo đã gắn bước' : '',d.pendingCount ? d.pendingCount+' cảnh báo cần đối chiếu bước' : ''].filter(Boolean);
    if(totals.length)panel.append(n('p',totals.join(' · '),'muted'));
    const wrap=n('div',undefined,'table-wrap'),table=n('table'),head=n('thead'),hr=n('tr'),body=n('tbody');
    for(const title of ['Mục tiêu / kỹ thuật kiểm thử','Rule đã cảnh báo','Kết quả quan sát','Đối chiếu tiếp theo'])hr.append(n('th',title));
    head.append(hr);table.append(head,body);
    for(const t of d.techniques){
      const row=n('tr'),target=n('td'),rules=n('td'),result=n('td'),next=n('td');
      target.append(n('strong',t.id));
      target.append(n('small',t.steps.map(s=>`Bước ${s.index}: ${s.command_success===true?'lệnh thành công':['error','failed'].includes(s.command_status)?'lệnh lỗi':'đã thực thi'}`).join(' · ')));
      if(t.steps.some(s=>s.role!=='test'))target.append(n('small','Vai trò chưa phân loại; đối chiếu theo mã ATT&CK đã khai báo.'));
      for(const name of uniq(t.steps.map(s=>s.name || 'Hành vi kiểm thử')))target.append(n('p',name));
      for(const r of t.rules){const box=n('div',undefined,'mapping-rule');box.append(n('strong',`${r.id} · ${r.count} cảnh báo`),n('small',r.name));rules.append(box);}
      if(!t.rules.length)rules.append(n('span','Chưa thấy rule có mã khớp trong dữ liệu đã thu'));
      const outcome = t.events.length ? 'Có cảnh báo khớp ATT&CK'
        : d.fixture ? 'Minh họa' : !d.trusted ? 'Chờ xác minh nguồn'
          : d.partial ? 'Đang chờ hoàn tất thu thập' : 'Chưa quan sát cảnh báo khớp';
      result.append(n('span',outcome,'mapping-label '+(t.events.length?'candidate':'pending')));
      if(t.events.length)result.append(n('p',[t.linked.length ? t.linked.length+' đã gắn bước' : '',t.pending ? t.pending+' cần đối chiếu' : ''].filter(Boolean).join(' · ')));
      if(t.linked.length && t.steps.some(s=>['error','failed'].includes(s.command_status)))result.append(n('p','Có cảnh báo dù lệnh trả lỗi; chưa chứng minh hành vi đã hoàn thành.'));
      next.append(n('p',t.pending?'Đối chiếu PID/marker và thời điểm với bước thực thi để xác nhận nguồn cảnh báo.':t.events.length?'Đối chiếu nội dung rule với tiêu chí hành vi để kết luận mức phát hiện.':'Kiểm tra nguồn telemetry, nội dung rule và mapping ATT&CK; chưa kết luận SOC bỏ sót.'));
      if (t.events.length) {
        const detail = n('details', undefined, 'mapping-alert-details');
        detail.dataset.technique = t.id;
        detail.open = openTechniques.has(t.id);
        detail.append(n('summary', 'Xem bằng chứng cảnh báo'));
        for (const e of t.events) {
          const attribution = t.linked.includes(e) ? 'Bước ' + e.correlation.step_index : 'Chờ đối chiếu bước';
          detail.append(n('p', `${e.timestamp} · Rule ${e.rule.id} · ${attribution} · ${e.index}/${e.document_id}`));
        }
        next.append(detail);
      }
      row.append(target,rules,result,next);body.append(row);
    }
    if(!d.techniques.length){const tr=n('tr'),td=n('td','Chưa có kỹ thuật ATT&CK từ hành vi kiểm thử đã chạy để đối chiếu.');td.colSpan=4;tr.append(td);body.append(tr);}
    wrap.append(table);
    const evidence = n('details', undefined, 'mapping-evidence');
    evidence.open = evidenceOpen;
    evidence.append(n('summary', 'Bảng đối chiếu và bằng chứng cảnh báo'), wrap,
      n('p','Một cảnh báo có thể chứa nhiều mã ATT&CK. Tổng của phiên đếm mỗi cảnh báo một lần.','muted'));
    panel.append(evidence);
  }
  root.addEventListener('soc-report',e=>render(e.detail));
  if(root.SOCReportSnapshot)render(root.SOCReportSnapshot);
})(typeof window === 'undefined' ? globalThis : window);
