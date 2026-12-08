(function (root) {
  'use strict';
  const uniq = values => [...new Set(values)];
  const ids = values => uniq((Array.isArray(values) ? values : []).filter(x => typeof x === 'string' && /^T\d{4}(\.\d{3})?$/.test(x)));
  const key = e => JSON.stringify([e.index, e.document_id]);
  const titles = {detected:'Phát hiện phù hợp',activity:'Ghi nhận hoạt động · cần đối chiếu',not_observed:'Không quan sát thấy phát hiện',pending:'Cần đối chiếu',unrun:'Chưa hoàn tất thực thi'};
  function model(report) {
    const evaluation = report.behavior_tracking?.evaluation;
    const traces = new Map((evaluation?.rows || []).map(x => [x.index, x]));
    const events = new Map((report.evidence || []).filter(e => e.index && e.document_id).map(e => [key(e), e]));
    const trusted = report.collection?.identity_policy?.verified === true;
    const fixture = report.collection?.fixture === true;
    const rows = (report.behavior_tracking?.rows || []).filter(x => x.role === 'test').map(row => {
      const trace = traces.get(row.index);
      const refs = uniq((row.evidence || []).map(key));
      const linked = refs.map(k => events.get(k)).filter(e => e && trusted && !e.test_marker && e.correlation?.ambiguous === false && e.correlation?.step_index === row.index);
      const alerts = linked.filter(e => String(e.index).startsWith('wazuh-alerts-') && e.rule?.id);
      const rules = new Map();
      for (const event of alerts) {
        const id = String(event.rule.id);
        const rule = rules.get(id) || {id, name:event.rule.description || '', tags:[], refs:[]};
        rule.tags = ids([...rule.tags, ...(event.rule.mitre_ids || [])]);
        rule.refs.push(event); rules.set(id, rule);
      }
      const verifiedBehavior = ['endpoint_reported','corroborated'].includes(row.behavior_status);
      const complete = report.collection?.status === 'complete' && report.collection?.truncated === false && report.collection?.ingest_pending === false && !report.collection?.error;
      const criterion = trace?.criterion;
      const detectionRefs = (trace?.evidence || []).map(ref => events.get(key(ref))).filter(e => e && alerts.includes(e));
      const semanticDetection = !fixture && row.command_success === true && trace?.status === 'detected' && trace.reason === 'semantic_rule_matched' && criterion && detectionRefs.length > 0;
      const negative = !fixture && row.command_success === true && trace?.status === 'no_detection_observed' && criterion && verifiedBehavior && complete && trusted;
      const state = row.command_success !== true ? 'unrun' : semanticDetection ? 'detected' : negative ? 'not_observed' : linked.length ? 'activity' : 'pending';
      return {...row, techniques:ids(row.techniques), rules:[...rules.values()], linked, trace, state, detectionRefs};
    });
    const techniques = uniq(rows.filter(x => x.command_success === true).flatMap(x => x.techniques)).sort().map(id => {
      const members = rows.filter(x => x.command_success === true && x.techniques.includes(id));
      return {id, total:members.length, counts:Object.fromEntries(Object.keys(titles).map(s => [s,members.filter(x => x.state === s).length]))};
    });
    const detected = rows.filter(x => x.state === 'detected').length;
    const evaluated = rows.filter(x => ['detected','not_observed'].includes(x.state)).length;
    const scenario = !rows.length ? 'Chưa có hành vi kiểm thử được phân loại' : rows.some(x => !['detected','not_observed'].includes(x.state)) ? 'Cần đối chiếu để kết luận kịch bản' : detected === rows.length ? 'Phát hiện đầy đủ trong phạm vi kiểm thử' : detected > 0 ? 'Phát hiện một phần' : 'Không quan sát thấy phát hiện';
    return {rows, techniques, detected, evaluated, scenario, fixture};
  }
  if (typeof module !== 'undefined' && module.exports) module.exports = {model};
  if (!root.document) return;
  const n = (tag,text,cls) => {const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e;};
  const panel = document.getElementById('attack-mapping');
  if (!panel) return;
  function render(report) {
    const data = model(report);
    panel.replaceChildren(n('h2','Đối chiếu hành vi · ATT&CK · Rule Wazuh'));
    panel.append(n('p',data.scenario,'mapping-conclusion'));
    if(data.fixture) panel.append(n('p','Dữ liệu mô phỏng — không tính là kết quả SOC thực tế.'));
    const cards=n('div',undefined,'mapping-metrics');
    for(const [label,value] of [['Kỹ thuật đã kiểm thử',data.techniques.length],['Hành vi có kết luận',`${data.evaluated}/${data.rows.length}`],['Hành vi phát hiện phù hợp',data.evaluated ? `${data.detected}/${data.evaluated}` : 'Chờ đối chiếu']]) {
      const card=n('div');card.append(n('small',label),n('strong',String(value)));cards.append(card);
    }
    panel.append(cards,n('p','Phạm vi: hành vi kiểm thử chính của phiên. Mã ATT&CK trùng nhau chỉ là đối chiếu metadata, không tự chứng minh phát hiện.','muted'));
    const chart=n('div',undefined,'mapping-chart');
    for(const t of data.techniques) {
      const line=n('div',undefined,'mapping-chart-row');
      const a=n('a',t.id);a.href='https://attack.mitre.org/techniques/'+t.id.replace('.','/')+'/';a.target='_blank';a.rel='noopener noreferrer';
      const bar=n('div',undefined,'mapping-bar');bar.setAttribute('role','img');
      bar.setAttribute('aria-label',Object.entries(t.counts).filter(([,v])=>v).map(([s,v])=>`${titles[s]}: ${v}`).join('; '));
      for(const [s,v] of Object.entries(t.counts)) if(v){const segment=n('span',undefined,'mapping-segment '+s);segment.style.width=`${v/t.total*100}%`;segment.title=`${titles[s]}: ${v}/${t.total}`;bar.append(segment);}
      line.append(a,bar,n('small',`${t.counts.detected}/${t.total} hành vi có phát hiện`));chart.append(line);
    }
    if(data.techniques.length){const legend=n('div',undefined,'mapping-legend');for(const s of ['detected','activity','not_observed','pending'])legend.append(n('span',titles[s],'mapping-label '+s));panel.append(chart,legend);}
    const wrap=n('div',undefined,'table-wrap'),table=n('table'),head=n('thead'),hr=n('tr'),body=n('tbody');
    for(const title of ['Hành vi / ATT&CK từ kịch bản','Rule Wazuh gắn với hành vi','Kết quả đối chiếu','Việc tiếp theo'])hr.append(n('th',title));
    head.append(hr);table.append(head,body);
    for(const row of data.rows){
      const tr=n('tr'),behavior=n('td'),rules=n('td'),result=n('td'),next=n('td');
      behavior.append(n('strong',row.name || 'Hành vi kiểm thử'),n('p',row.techniques.join(' · ') || 'Cần bổ sung mapping ATT&CK cho kịch bản'));
      const detail=n('details');detail.append(n('summary','Nguồn mapping và bằng chứng'),n('p','Ability: '+(row.ability_id || 'Không có trong snapshot')),n('p','Phiên bản nguồn: '+(row.source_version || row.source_revision || 'Không có trong snapshot')));
      if(row.trace?.criterion)detail.append(n('p','Tiêu chí của dự án: '+JSON.stringify(row.trace.criterion)));
      for(const rule of row.rules){
        const box=n('div',undefined,'mapping-rule');box.append(n('strong',`${rule.id} · ${rule.name}`),n('small','MITRE do Wazuh khai báo: '+(rule.tags.join(', ')||'Rule không có tag trong cảnh báo')));
        const matches=rule.tags.filter(id=>row.techniques.includes(id));if(matches.length)box.append(n('small','Trùng mã với kịch bản: '+matches.join(', ')));
        rules.append(box);
      }
      if(!row.rules.length)rules.append(n('span','Chưa có rule liên kết duy nhất với hành vi'));
      for(const e of row.linked) detail.append(n('p',`${e.timestamp || ''} · Rule ${e.rule?.id || '—'} · ${e.correlation?.method || ''} · ${e.index}/${e.document_id}`));
      const matched=uniq(row.detectionRefs.map(e=>String(e.rule.id)));
      result.append(n('span',titles[row.state],'mapping-label '+row.state));
      if(matched.length && row.state==='detected')result.append(n('p','Rule đáp ứng tiêu chí: '+matched.join(', ')));
      const actions={detected:'Duy trì rule và đưa hành vi này vào bộ kiểm thử hồi quy.',not_observed:'Rà soát điều kiện rule và bổ sung kiểm thử phát hiện hành vi.',activity:'Đối chiếu nội dung alert với tiêu chí hành vi; log tiến trình không tự chứng minh phát hiện kỹ thuật.',pending:'Đối chiếu nguồn log, liên kết với hành vi và tiêu chí phát hiện.',unrun:'Hoàn tất thực thi hành vi trước khi đánh giá SOC.'};
      next.append(n('p',actions[row.state]));
      if(!row.techniques.length)next.append(n('p','Rà soát command nguồn để bổ sung mã ATT&CK.'));
      next.append(detail);tr.append(behavior,rules,result,next);body.append(tr);
    }
    if(!data.rows.length){const tr=n('tr'),td=n('td','Báo cáo này chưa có hành vi được phân loại để lập bảng mapping.');td.colSpan=4;tr.append(td);body.append(tr);}
    wrap.append(table);panel.append(wrap);
  }
  root.addEventListener('soc-report',e=>render(e.detail));
  if(root.SOCReportSnapshot)render(root.SOCReportSnapshot);
})(typeof window === 'undefined' ? globalThis : window);
