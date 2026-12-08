(function () {
  'use strict';
  const el = id => document.getElementById(id);
  const activeStates = ['confirmed','registering','creating_operation','running','stop_requested','recovery_required'];
  const labels = {ready:'Sẵn sàng để xác nhận',blocked:'Cần xử lý trước khi chạy',confirmed:'Đã xác nhận, đang kiểm tra lại',
    registering:'Đang đăng ký artifact riêng',creating_operation:'Đang tạo operation',running:'Đang thực thi',
    completed:'Các lệnh đã hoàn tất',failed:'Lượt thực thi có lỗi',stop_requested:'Đã yêu cầu dừng',
    stopped:'Đã dừng gửi lệnh mới',recovery_required:'Cần đối soát và phục hồi'};
  let selected = null, value = null, timer = null, busy = false, generation = 0, failures = 0;
  let expiredByServer = false;
  const lastExecState = new Map();
  const node = (tag,text) => { const n=document.createElement(tag); if(text!==undefined)n.textContent=text; return n; };
  const toast = (msg, kind = 'info') => { if (window.SOCToast) window.SOCToast(msg, kind); };
  const unref = tid => { if (tid && typeof tid.unref === 'function') tid.unref(); return tid; };
  async function api(path,body) {
    const options = {};
    if (body !== undefined) {
      const meta=await (await fetch('/api/meta')).json();
      Object.assign(options,{method:'POST',headers:{'Content-Type':'application/json','X-Survey-Token':meta.token},body:JSON.stringify(body)});
    }
    let response;
    try { response=await fetch(path,options); }
    catch (_) { throw Error('Mất kết nối với backend. Kiểm tra Console/tunnel và lịch sử thực thi trước khi gửi lại.'); }
    let result;
    try { result=await response.json(); }
    catch (_) { throw Error('Backend trả phản hồi không hợp lệ (HTTP '+response.status+'). Kiểm tra lịch sử thực thi trước khi gửi lại.'); }
    if(!response.ok)throw Error(result.error || 'Không đọc được trạng thái thực thi.');
    return result;
  }
  function previewExpiresAt() {
    const seconds = value?.preflight?.policy?.preview_ttl_seconds;
    return Number.isFinite(seconds) ? Date.parse(value.created_at) + seconds * 1000 : NaN;
  }
  function controls() {
    const expired = value?.state === 'ready' && (expiredByServer || Date.now() >= previewExpiresAt());
    const policyChanged = value?.state === 'ready' && !!el('execution-independent')?.checked !== !!value?.preflight?.independent_steps;
    const ready = value?.state === 'ready' && !expired && !policyChanged;
    el('execution-confirm').disabled=busy || !ready || !el('execution-ack').checked || el('execution-target-confirm').value.trim()!==value.target.ip;
    el('execution-stop').hidden=!value || !activeStates.includes(value.state);
    el('execution-stop').disabled=busy || !!value?.stop_requested_at;
    el('execution-reconcile').hidden=!value || !['recovery_required','stop_requested'].includes(value.state);
    el('execution-reconcile').disabled=busy;
    el('execution-confirmation').hidden=!ready;
    el('execution-refresh-preview').hidden=!(expired || policyChanged || (value?.state === 'blocked' && selected));
    if(policyChanged)el('execution-status').textContent='Tùy chọn đã đổi. Kiểm tra lại trước khi xác nhận.';
    el('execution-refresh-preview').disabled=busy;
    if (expired) {
      el('execution-status').textContent='Bản xem trước đã hết hạn';
      el('execution-message').textContent='Kiểm tra lại điều kiện để tạo bản xem trước mới.';
    }
  }
  function renderChecks(record) {
    const check = record.preflight;
    const errors = [...(check?.blockers || []), record.error];
    const messages = [...new Set([...errors, ...(check?.warnings || [])].filter(Boolean))];
    const technical = el('execution-technical');
    technical.hidden = !messages.length;
    el('execution-blockers').textContent = messages.join('\n');

    const issues = el('execution-issues');
    issues.replaceChildren();
    const items = window.ScenarioCore.summarizeBlockers(errors);
    issues.hidden = record.state !== 'blocked';
    if (issues.hidden) return;
    const list = node('ul');
    for (const {text, action, steps} of items.slice(0, 4)) {
      const item = node('li');
      item.append(node('strong',text));
      if (steps.length) item.append(node('small','Bước '+steps.join(', ')));
      if (action) item.append(node('p',action));
      list.append(item);
    }
    if (items.length) issues.append(list);
    else issues.append(node('p','Phiên kiểm tra không ghi rõ lý do. Kiểm tra lại hoặc xem chi tiết.'));
    if (items.length > 4) issues.append(node('p','Xem chi tiết kiểm tra để đối chiếu các mục còn lại.'));
  }
  function render(record) {
    expiredByServer=false;
    const prevState = lastExecState.get(record.id);
    lastExecState.set(record.id, record.state);
    if (prevState && activeStates.includes(prevState) && !activeStates.includes(record.state)) {
      toast('Thực thi: ' + (labels[record.state] || record.state), record.state === 'completed' ? 'good' : record.state === 'stopped' ? 'warn' : 'bad');
    }
    value=record;el('scenario-execution').hidden=false;
    el('execution-status').textContent=labels[record.state] || record.state;
    const stepsList = record.steps || [];
    const totalSteps = stepsList.length;
    const doneSteps = stepsList.filter(s => !['pending','queued','running'].includes(s.state)).length;
    if (totalSteps > 0 && (activeStates.includes(record.state) || ['completed','failed','stopped'].includes(record.state))) {
      const pct = Math.round((doneSteps / totalSteps) * 100);
      el('execution-progress-line').hidden = false;
      if (activeStates.includes(record.state) && doneSteps === 0 && ['confirmed','registering','creating_operation'].includes(record.state)) {
        el('execution-progress-fill').className = 'activity-indicator running';
        el('execution-progress-fill').style.width = '';
        el('execution-progress-number').textContent = labels[record.state] || 'Đang chuẩn bị';
      } else {
        el('execution-progress-fill').className = 'activity-indicator determinate';
        el('execution-progress-fill').style.width = pct + '%';
        el('execution-progress-number').textContent = doneSteps + '/' + totalSteps + ' bước (' + pct + '%)';
      }
    } else if (activeStates.includes(record.state)) {
      el('execution-progress-line').hidden = false;
      el('execution-progress-fill').className = 'activity-indicator running';
      el('execution-progress-fill').style.width = '';
      el('execution-progress-number').textContent = labels[record.state] || 'Đang chạy';
    } else {
      el('execution-progress-line').hidden = true;
      el('execution-progress-fill').className = 'activity-indicator';
      el('execution-progress-fill').style.width = '';
    }
    el('execution-identity').textContent='Mục tiêu: '+record.target.host+' · '+record.target.ip;
    el('execution-operation').textContent=record.operation_id ? 'Đã tạo phiên thực thi CALDERA' : '';
    el('execution-caldera-link').hidden=!record.operation_url;
    if(record.operation_url && /^https?:\/\//.test(record.operation_url))el('execution-caldera-link').href=record.operation_url;
    const check=record.preflight;
    if (check?.independent_steps) el('execution-status').textContent += ' · Tiếp tục các bước độc lập khi lỗi';
    if(record.state==='failed' && record.command_status==='incomplete')el('execution-status').textContent='Hoàn tất lượt chạy — có lỗi';
    el('execution-context').textContent='Phạm vi: '+(check?.scope || []).join(', ')+' · Paw: '+(record.target.paw || 'chưa xác định')+' · Execution: '+record.id+(record.operation_id?' · Operation: '+record.operation_id:'')+' · Survey: '+(check?.survey?.survey_run_id || 'chưa có')+' · Khảo sát lúc: '+(check?.survey?.finished_at || 'chưa xác minh')+' · Plan SHA-256: '+record.plan_sha256;
    renderChecks(record);
    const cmdMap={completed:'Hoàn tất',success:'Hoàn tất',failed:'Thất bại',error:'Lỗi',running:'Đang chạy',not_run:'Chưa chạy',unknown:'Chưa xác minh'};
    const behMap={endpoint_reported:'Endpoint báo cáo',corroborated:'Đã đối chứng',not_evaluated:'Chưa kiểm chứng',unknown:'Chưa kiểm chứng'};
    const detMap={detected:'Đã thấy phát hiện đúng hành vi',no_detection_observed:'Chưa thấy phát hiện đúng hành vi',not_evaluable:'Chưa đủ dữ liệu để kết luận',matched_alert:'Có cảnh báo gắn với phiên',unknown:'Chưa đánh giá'};
    el('execution-detection').textContent='Lệnh: '+(cmdMap[record.command_status]||record.command_status)+' · Hành vi: '+(behMap[record.behavior_evidence]||record.behavior_evidence)+' · Đánh giá SOC: '+(detMap[record.detection]||record.detection);
    el('execution-step-list').replaceChildren();
    const stepStateMap={completed:'Hoàn tất',failed:'Thất bại',error:'Lỗi',running:'Đang chạy',pending:'Đang chờ',queued:'Đang chờ',not_run:'Chưa chạy'};
    for(const step of record.steps || []) {
      const item=node('li',step.name+' — '+(stepStateMap[step.state]||step.state)+(step.exit_code!==undefined?' · mã thoát '+step.exit_code:''));
      const preview=check?.steps?.find(s=>s.index===step.index);
      const validation=record.validation?.steps?.find(s=>s.index===step.index);
      const detail=node('details');detail.append(node('summary','Nguồn lệnh, tác động và điều kiện'));
      if(validation)item.append(node('p', 'Kiểm tra: '+({ready:'Sẵn sàng',needs_information:'Cần bổ sung',unsupported:'Chưa hỗ trợ'}[validation.status] || validation.status)));
      if(validation?.next_action)detail.append(node('p',validation.next_action));
      if(preview) {
        if (preview.runner_evidence) {
          const runner = preview.runner_evidence;
          detail.append(node('p', 'CALDERA xác nhận executor ' + runner.executor + ' trên ' + runner.paw
            + ' · Quyền quan sát: ' + (runner.observed_privilege || 'chưa xác minh')
            + ' · Quyền trong catalog: ' + (preview.catalog_privilege || 'chưa khai báo')
            + ' · Quyền theo preflight: ' + (preview.required_privilege || 'chưa xác định')));
        }
        detail.append(node('p',preview.source_ability_id+' · '+preview.executor.platform+'/'+preview.executor.name+' · catalog/CALDERA: '+preview.registration),
          node('p',preview.impacts),node('p','Đăng ký bản riêng, không ghi đè ability dùng chung. Cleanup: '+JSON.stringify(preview.cleanup)),
          node('pre',preview.command),node('p','Tham số: '+JSON.stringify(preview.parameters)),node('p',(preview.blockers || []).join('\n')));
      }
      if(step.stdout || step.stderr)detail.append(node('pre',(step.stdout || '')+'\n'+(step.stderr || '')));
      item.append(detail);el('execution-step-list').append(item);
    }
    el('execution-artifacts').replaceChildren();
    for(const name of (record.files || ['execution_request.json','execution_preflight.json','execution_result.json'])) {
      if((name==='execution_manifest.json' && !record.mapping) || (name==='operation-summary.json' && !record.operation_id))continue;
      const a=node('a',name);a.href='/api/executions/'+record.id+'/files/'+name;a.download=name;
      el('execution-artifacts').append(a,document.createTextNode(' · '));
    }
    const reportLink=node('a','Mở báo cáo trực tiếp');reportLink.href='/report.html?execution='+record.id;reportLink.target='_blank';reportLink.rel='noopener';el('execution-artifacts').append(reportLink);
    controls();
    loadTelemetry(record.id);
  }
  function schedule() {
    clearTimeout(timer);
    if(value && activeStates.includes(value.state) && value.state!=='recovery_required')timer=unref(setTimeout(poll,2000));
    if (value?.state === 'ready') {
      const remaining = previewExpiresAt() - Date.now();
      if (remaining > 0) timer = unref(setTimeout(controls, remaining));
    }
  }
  async function poll() {
    if(!value)return;
    const id=value.id, version=generation;
    try {
      const record=await api('/api/executions/'+id);
      if(version!==generation)return;
      failures=0;render(record);schedule();
    } catch(error) {
      if(version!==generation)return;
      el('execution-message').textContent=error.message;
      if(++failures<5)timer=unref(setTimeout(poll,Math.min(15000,failures*3000)));
    }
  }
  async function open(id, startOnClick = false) {
    if(busy)return;
    const version=++generation;clearTimeout(timer);busy=true;value=null;controls();
    el('execution-step-list').replaceChildren();el('execution-blockers').textContent='';el('execution-operation').textContent='';el('execution-identity').textContent='';
    el('execution-issues').hidden=true;el('execution-technical').hidden=true;
    el('scenario-execution').hidden=false;el('execution-status').textContent='Đang kiểm tra điều kiện, chưa gửi lệnh';
    el('execution-progress-line').hidden=false;el('execution-progress-fill').className='activity-indicator running';el('execution-progress-fill').style.width='';el('execution-progress-number').textContent='Đang preflight…';
    el('execution-message').textContent='';el('execution-ack').checked=false;el('execution-target-confirm').value='';
    try {
      const record=await api('/api/scenarios/'+id+'/execute',{start_on_click:startOnClick,independent_steps:!!el('execution-independent')?.checked});
      if(version!==generation)return;
      selected=id;
      toast(record.state==='ready'?'Đã tạo bản xem trước thực thi.':record.state==='blocked'?'Chưa đủ điều kiện thực thi.':'Đã cập nhật trạng thái thực thi.',record.state==='ready'?'good':record.state==='blocked'?'warn':'info');
      render(record);schedule();
    } catch(error){if(version===generation){el('execution-status').textContent='Không nhận được kết quả kiểm tra điều kiện';el('execution-message').textContent=error.message;el('execution-progress-line').hidden=true;toast(error.message,'bad');}}
    finally{busy=false;controls();}
  }
  async function action(name) {
    if(!value || busy)return;
    controls();
    if(name==='confirm' && el('execution-confirm').disabled)return;
    const btn=el('execution-'+name), prevText=btn?.textContent;
    if(btn)btn.textContent='Đang xử lý…';
    busy=true;controls();const version=generation;
    let reportTab=null;
    try { if(name==='confirm' && typeof window.open==='function')reportTab=window.open('about:blank','_blank'); } catch(_) { /* The persistent report link remains available. */ }
    if(reportTab){reportTab.opener=null;reportTab.document.title='Preparing execution report';}
    try {
      const body=name==='confirm'?{confirmed:true,target_ip:el('execution-target-confirm').value.trim(),plan_sha256:value.plan_sha256}:{};
      const record=await api('/api/executions/'+value.id+'/'+name,body);
      if(reportTab)reportTab.location.replace('/report.html?execution='+record.id);
      if(version!==generation)return;
      toast(name==='confirm'?'Đã xác nhận thực thi trên CALDERA.':name==='stop'?'Đã gửi yêu cầu dừng operation.':'Đã gửi yêu cầu đối soát.',name==='stop'?'warn':'info');
      render(record);schedule();
    } catch(error){
      if(reportTab)reportTab.close();
      if(version===generation) {
        if (name === 'confirm' && error.message.startsWith('Preview hết hạn')) expiredByServer = true;
        el('execution-message').textContent=error.message;
        toast(error.message,'bad');
      }
    }
    finally{busy=false;if(btn&&prevText)btn.textContent=prevText;controls();}
  }
  async function select(job) {
    if(selected===job.id)return;
    selected=job.id;value=null;++generation;clearTimeout(timer);el('scenario-execution').hidden=true;
    if(job.execution_id){
      const version=generation;
      try{const record=await api('/api/executions/'+job.execution_id);if(version===generation){render(record);schedule();}}
      catch(error){el('execution-message').textContent=error.message;}
    }
  }
  let telemetryLoading=false, telemetryVersion=0, telemetryTimer=null;
  async function loadTelemetry(id) {
    const version=++telemetryVersion;
    try {
      const report=await api('/api/executions/'+id+'/telemetry');
      if(!value || value.id!==id || version!==telemetryVersion)return;
      const c=report.collection || {}, counts=report.counts || {};
      const colLabels={queued:'Đang chuẩn bị',collecting:'Đang thu thập',watching_execution:'Đang theo dõi thực thi',waiting_ingest:'Chờ đồng bộ log',complete:'Đã thu thập',degraded:'Thu thập chưa đầy đủ',not_collected:'Chưa thu thập'};
      const behLabels={corroborated:'Đã đối chứng',endpoint_reported:'Endpoint báo cáo',unknown:'Chưa kiểm chứng'};
      const telLabels={partial:'Có dữ liệu một phần',complete:'Đầy đủ',unavailable:'Không đọc được',unknown:'Chưa xác minh'};
      const detLabels={detected:'Đã thấy phát hiện đúng hành vi',no_detection_observed:'Chưa thấy phát hiện đúng hành vi',not_evaluable:'Chưa đủ dữ liệu để kết luận',matched_alert:'Có cảnh báo gắn với phiên',unknown:'Chưa đánh giá'};
      const modeLabels={alerts_only:'Chỉ có cảnh báo, chưa có log chi tiết',alerts_and_archives:'Có cảnh báo và log chi tiết'};
      const qualityLabels={exact_within_query:'Đầy đủ trong cửa sổ truy vấn',lower_bound:'Giới hạn dưới',unavailable:'Chưa khả dụng'};
      el('telemetry-summary').textContent='Thu thập: '+(colLabels[c.status]||c.status)+' · Hành vi: '+(behLabels[report.behavior_status]||report.behavior_status)+' · Telemetry: '+(telLabels[report.telemetry_status]||report.telemetry_status)+' · Đánh giá SOC: '+(detLabels[report.detection_status]||report.detection_status);
      el('telemetry-coverage').textContent='Nguồn dữ liệu: '+(modeLabels[c.mode]||'Chưa xác minh')+' · Log ghi nhận: '+(counts.events || 0)+' · Cảnh báo gắn với phiên: '+(counts.correlated || 0)+' · '+(c.error ? c.error.code+' — kiểm tra cấu hình/quyền đọc; không cần chạy lại.' : (c.ingest_pending ? 'Đang chờ đồng bộ log; có thể làm mới sau '+c.window?.ingest_deadline : ''));
      const comp=report.expected_reality, c2=report.counts_v2;
      if(c2)el('telemetry-coverage').textContent='Nguồn dữ liệu: '+(modeLabels[c.mode]||'Chưa xác minh')+' · Log chi tiết: '+(c2.raw_event_count ?? 'chưa có')+' · Cảnh báo cùng máy và thời điểm: '+(c2.candidate_alert_documents ?? 'chưa có')+' · Cảnh báo gắn với phiên: '+(c2.correlated_alert_documents ?? 'chưa có')+' · '+(qualityLabels[c2.count_quality]||c2.count_quality);
      if(el('telemetry-metrics') && comp) {
        const rate=r=>r.denominator ? r.numerator+'/'+r.denominator+' ('+r.percent.toFixed(1)+'%)' : 'N/A (0/0)';
        el('telemetry-metrics').textContent='Thao tác hoàn tất: '+rate(comp.execution_completion)+' · Có log phù hợp: '+rate(comp.telemetry_coverage)+' · Chưa đủ dữ liệu: '+comp.telemetry_coverage.not_evaluated+' · Có quy tắc cảnh báo: '+rate(comp.alert_coverage);
        const table=node('table'), header=node('tr');
        for(const title of ['Bước','Lệnh','Kỳ vọng log','Quan sát thực tế','Cảnh báo liên quan','Hành vi'])header.append(node('th',title));
        table.append(header);
        const stepCmd={completed:'Hoàn tất',failed:'Thất bại',error:'Lỗi',not_run:'Chưa chạy',running:'Đang chạy'};
        const stepBeh={endpoint_reported:'Endpoint báo cáo',corroborated:'Đã đối chứng',unknown:'Chưa kiểm chứng',not_verified:'Chưa kiểm chứng'};
        for(const row of comp.steps) {
          const tr=node('tr');
          for(const v of [row.index,stepCmd[row.command_status]||row.command_status,row.expected.telemetry.criterion==='at_least_one_correlated_process_launch'?'Khởi chạy tiến trình':(row.expected.telemetry.criterion || 'Chưa định nghĩa'),row.telemetry_matched?'Có bằng chứng':'Chưa đủ điều kiện',row.correlated_alert_count ?? 'Chưa xác minh',stepBeh[row.behavior_status]||'Chưa kiểm chứng'])tr.append(node('td',String(v)));
          table.append(tr);
        }
        el('telemetry-step-comparison').replaceChildren(table);
        el('telemetry-operations').textContent=JSON.stringify({metrics:report.operations,techniques:comp.techniques,window:c.window,error:c.error,identity:c.identity_policy,expected_origin:report.expected_contract?.origin},null,2);
      }
      el('telemetry-json').href='/api/executions/'+id+'/telemetry/report.json';
      el('telemetry-markdown').href='/api/executions/'+id+'/telemetry/report.md';
      if(['queued','collecting','watching_execution','waiting_ingest'].includes(c.status)){clearTimeout(telemetryTimer);telemetryTimer=unref(setTimeout(()=>loadTelemetry(id),5000));}
    } catch(error){if(value?.id===id)el('telemetry-summary').textContent=error.message;}
  }
  el('telemetry-refresh').onclick=async()=>{
    if(!value || telemetryLoading)return;
    const id=value.id, btn=el('telemetry-refresh'), prevText=btn.textContent;
    telemetryLoading=true;btn.disabled=true;btn.textContent='Đang gửi yêu cầu…';
    try{const result=await api('/api/executions/'+id+'/telemetry/refresh',{});const msg=result.status==='waiting_execution_end'?'Chờ execution kết thúc; không chạy lại operation.':'Đã xếp lịch thu thập; không chạy lại operation.';el('telemetry-summary').textContent=msg;toast(msg,'info');clearTimeout(telemetryTimer);telemetryTimer=unref(setTimeout(()=>loadTelemetry(id),2000));}
    catch(error){el('telemetry-summary').textContent=error.message;toast(error.message,'bad');}
    finally{telemetryLoading=false;btn.disabled=false;btn.textContent=prevText||'Làm mới telemetry';}
  };
  el('execution-independent').onchange=controls;
  el('execution-target-confirm').oninput=controls;el('execution-ack').onchange=controls;
  el('execution-refresh-preview').onclick=()=>{if(selected) return open(selected);};
  for(const name of ['confirm','stop','reconcile'])el('execution-'+name).onclick=()=>action(name);
  window.addEventListener('pagehide',()=>{clearTimeout(timer);timer=null;clearTimeout(telemetryTimer);telemetryTimer=null;});
  api('/api/telemetry/diagnostic').then(d=>{if(d.http_status===200)el('wazuh-connectivity-status').textContent='Lần kiểm tra kết nối Wazuh gần nhất: '+new Date(d.checked_at).toLocaleString('vi-VN')+' · Chế độ '+({alerts_only:'chỉ có cảnh báo, chưa có log chi tiết',alerts_and_archives:'cảnh báo và log chi tiết'}[d.mode]||d.mode)+' · Đây là snapshot kiểm tra kết nối, không phải kết quả phiên đang xem.';}).catch(()=>{});
  window.ScenarioExecutionUI={open,select};
})();
