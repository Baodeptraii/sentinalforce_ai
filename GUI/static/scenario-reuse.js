(function(){
  'use strict';
  const $=id=>document.getElementById(id), n=(tag,text)=>{const e=document.createElement(tag);if(text!==undefined)e.textContent=text;return e;};
  let records=[],busy=false;
  async function api(path,body){
    const options={};
    if(body!==undefined){const meta=await (await fetch('/api/meta')).json();options.method='POST';options.headers={'Content-Type':'application/json','X-Survey-Token':meta.token};options.body=JSON.stringify(body);}
    const response=await fetch(path,options),data=await response.json();if(!response.ok)throw Error(data.error||'Không đọc được kịch bản.');return data;
  }
  function render(){
    const selected=$('reuse-choice').value,filter=$('reuse-status').value;
    const shown=records.filter(r=>filter==='all'||filter==='saved'&&r.saved||filter==='completed'&&r.completed_runs>0||filter==='report'&&r.executions.some(x=>x.state==='completed'&&x.has_report)||filter==='alerts'&&r.with_alerts);
    $('reuse-choice').replaceChildren(n('option','Chọn kế hoạch đã tạo…'));$('reuse-choice').firstChild.value='';
    for(const row of shown){const opt=n('option',`${row.name} · ${row.target_ip||'—'} · ${row.completed_runs} lượt hoàn tất · ${row.reports} báo cáo`);opt.value=row.job_id;$('reuse-choice').append(opt);}
    if(shown.some(x=>x.job_id===selected))$('reuse-choice').value=selected;
    $('reuse-count').textContent=`${shown.length} kế hoạch · Không gọi LLM khi dùng lại.`;
    details();
  }
  function details(){
    $('reuse-runs').replaceChildren();const row=records.find(x=>x.job_id===$('reuse-choice').value);if(!row)return;
    for(const run of row.executions){const p=n('p',`${run.created_at||''} · ${run.state} · ${run.linked_alerts??'—'} alert liên kết `);if(run.has_report){const a=n('a','Xem báo cáo');a.href=run.report_url;p.append(a);}$('reuse-runs').append(p);}
    if(!row.executions.length)$('reuse-runs').append(n('p','Kế hoạch này chưa có lượt thực thi.'));
  }
  const toast=(msg,kind='info')=>{if(window.SOCToast)window.SOCToast(msg,kind);};
  async function act(fn,triggerId){if(busy)return;busy=true;const btn=triggerId?$(triggerId):null,prev=btn?.textContent;if(btn)btn.textContent='Đang xử lý…';for(const id of ['reuse-open','reuse-compatible','reuse-subset','reuse-reload','reuse-file-demo'])$(id).disabled=true;
    try{await fn();}catch(e){$('reuse-message').textContent=e.message;toast(e.message,'bad');}finally{busy=false;if(btn&&prev)btn.textContent=prev;for(const id of ['reuse-open','reuse-compatible','reuse-subset','reuse-reload','reuse-file-demo'])$(id).disabled=false;}}
  async function refresh(){const result=await api('/api/scenarios/workspace');records=result.items||[];render();}
  $('reuse-reload').onclick=()=>act(async()=>{await refresh();toast('Đã làm mới danh sách kế hoạch.','info');},'reuse-reload');$('reuse-status').onchange=render;$('reuse-choice').onchange=details;
  $('reuse-open').onclick=()=>act(async()=>{const id=$('reuse-choice').value;if(!id)throw Error('Chọn một kế hoạch.');await window.ScenarioReuseUI.load(id);$('reuse-message').textContent='Đã mở kế hoạch. Target giữ theo hồ sơ đã ghim; bấm Kiểm tra thực thi để xác nhận lại điều kiện.';toast('Đã mở kế hoạch đã lưu.','good');},'reuse-open');
  $('reuse-compatible').onclick=()=>act(async()=>{const id=window.ScenarioReuseUI.selected();if(!id)throw Error('Mở kế hoạch cần đối chiếu trước.');$('reuse-message').textContent='Đang tìm kế hoạch kiểm kê tương thích trong các bản đã tạo…';const result=await api('/api/scenarios/'+id+'/compatible',{});$('reuse-alternatives').replaceChildren(n('p',result.note));for(const row of result.alternatives){const button=n('button','Mở phương án: '+row.name);button.type='button';button.className='button secondary';button.onclick=()=>act(()=>window.ScenarioReuseUI.load(row.job_id));$('reuse-alternatives').append(button);}if(!result.alternatives.length)$('reuse-alternatives').append(n('p','Chưa có phương án kiểm kê đã tạo phù hợp. Không tự thay bằng lệnh mới.'));$('reuse-message').textContent=`${result.independent_indices.length} bước kiểm kê độc lập có thể tách; luôn cần kiểm tra và xác nhận trước khi chạy.`;toast('Đã kiểm tra phương án tương thích.','info');},'reuse-compatible');
  $('reuse-subset').onclick=()=>act(async()=>{const id=window.ScenarioReuseUI.selected();if(!id)throw Error('Mở kế hoạch gốc trước.');const result=await api('/api/scenarios/'+id+'/subset',{});await refresh();await window.ScenarioReuseUI.load(result.job_id);$('reuse-message').textContent=`Đã tạo kế hoạch con: giữ bước ${result.kept.join(', ')}; bỏ bước ${result.skipped.join(', ')||'không có'}. Chưa thực thi. Xem lại kế hoạch rồi xác nhận.`;toast('Đã tạo kế hoạch con; chưa thực thi.','good');},'reuse-subset');
  $('reuse-file-demo').onclick=()=>act(async()=>{
    const id=window.ScenarioReuseUI.selected();if(!id)throw Error('Mở một kế hoạch có Survey Windows endpoint trước để dùng hồ sơ đã ghim.');
    const result=await api('/api/scenarios/'+id+'/file-demo',{});
    await refresh();await window.ScenarioReuseUI.load(result.job_id);
    $('reuse-message').textContent='Đã chuẩn bị 6 bước file mẫu trong namespace riêng. Chưa chạy trên endpoint. Kiểm tra kế hoạch và xác nhận thực thi.';
    toast('Đã chuẩn bị 6 bước file mẫu; chưa chạy trên endpoint.','good');
  },'reuse-file-demo');
  refresh().catch(e=>{$('reuse-message').textContent=e.message;});
})();
