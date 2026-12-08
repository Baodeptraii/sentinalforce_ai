(function(){
'use strict';
const $=id=>document.getElementById(id), make=(tag,text,cls)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=String(text);if(cls)n.className=cls;return n;};
const number=v=>typeof v==='number'&&Number.isFinite(v)?v.toLocaleString('vi-VN'):'Chưa xác minh';
const when=v=>v&&Number.isFinite(Date.parse(v))?new Date(v).toLocaleString('vi-VN',{timeZone:'Asia/Ho_Chi_Minh'}):'Chưa xác minh';
const validId=id=>typeof id==='string'&&/^[a-f0-9]{32}$/.test(id);
const activeCollection=['queued','collecting','watching_execution','waiting_ingest'];
const states={completed:'Hoàn tất',failed:'Đã kết thúc · có lỗi',running:'Đang thực thi',queued:'Đang chờ',cancelled:'Đã hủy',error:'Lỗi thực thi',stopped:'Đã dừng',blocked:'Chưa đủ điều kiện',confirmed:'Đã xác nhận',registering:'Đang chuẩn bị',creating_operation:'Đang tạo operation',stop_requested:'Đang yêu cầu dừng',recovery_required:'Cần đối soát'};
const collectionLabels={queued:'Đang chuẩn bị',collecting:'Đang thu thập',watching_execution:'Đang theo dõi thực thi',waiting_ingest:'Chờ đồng bộ log',complete:'Đã thu thập',degraded:'Thu thập chưa đầy đủ',not_collected:'Chưa thu thập'};
const corrLabels={explicit_execution_id:'Khớp ID thực thi',explicit_operation_id:'Khớp ID operation',process_id_and_dispatch_interval:'Khớp PID và thời điểm',same_process_guid:'Cùng Process GUID',child_process_guid:'Tiến trình con cùng cây',powershell_emitter_pid_with_process_create_anchor:'Khớp tiến trình PowerShell',request_marker:'Khớp marker web'};
const identityKinds={historical_binding:'Gắn danh tính lịch sử',execution_snapshot:'Gắn từ ảnh chụp phiên',live_api:'Xác minh qua API',candidate_only:'Chỉ ứng viên',identity_drift:'Lệch danh tính'};
const errorLabels={http_401:'Lỗi xác thực Wazuh (401)',http_403:'Không đủ quyền truy cập Wazuh (403)',transport_or_tls_failure:'Lỗi kết nối hoặc chứng chỉ TLS',execution_window_over_budget:'Cửa sổ thời gian vượt giới hạn truy vấn',identity_binding_drift:'Danh tính agent không khớp thời điểm phiên',local_collection_failure:'Lỗi xử lý thu thập nội bộ',response_too_large:'Phản hồi vượt giới hạn kích thước'};
function executionSummary(r){
 const steps=r.steps||[], status=s=>s.command_status||s.state;
 const success=steps.filter(s=>status(s)==='completed').length;
 const errors=steps.filter(s=>['failed','error'].includes(status(s)) && (s.link_id||s.started_at||s.collected_at||s.finished_at)).length;
 const ran=steps.filter(s=>status(s)==='completed'||s.started_at||s.collected_at||(['failed','error'].includes(status(s))&&s.link_id)).length;
 return steps.length?`Đã chạy ${ran}/${steps.length} bước · ${success} thành công · ${errors} lỗi`:(states[r.execution_state||r.state]||'Chưa xác minh');
}
const scenarioName=r=>typeof r.scenario_name==='string'&&r.scenario_name.trim()||'Kịch bản chưa có tên';
let report=null,version=0,page=0,stream=null,refreshing=false;
const lastCollectionStatus=new Map();
function toast(message,kind='info'){
 const region=$('toast-region');
 if(!region||!message)return;
 const item=make('div',undefined,'toast-item');
 item.setAttribute('data-kind',kind);
 item.append(make('span',String(message)));
 const close=make('button','×','toast-close');
 close.type='button';close.setAttribute('aria-label','Đóng thông báo');
 let gone=false;const dismiss=()=>{if(gone)return;gone=true;item.remove();};
 close.onclick=dismiss;item.append(close);region.append(item);
 if(region.children.length>4)region.replaceChildren(...[...region.children].slice(-4));
 const tid=setTimeout(dismiss,4500);if(tid&&typeof tid.unref==='function')tid.unref();
}
async function get(path){const r=await fetch(path,{cache:'no-store'});if(!r.ok)throw Error('Không đọc được dữ liệu (HTTP '+r.status+').');return r.json();}
function cell(row,value){row.append(make('td',value??'Chưa xác minh'));}
function metric(title,value,note){const card=make('div',undefined,'card');card.append(make('p',title),make('strong',value,value==='Chưa xác minh'?'unknown-value':''),make('small',note));$('cards').append(card);}
function rate(title,r={}){
  const box=make('div',undefined,'rate'),head=make('div',undefined,'rate-header');
  const valid=r.denominator>0&&Number.isFinite(r.numerator)&&Number.isFinite(r.percent);
  head.append(make('span',title),make('strong',valid ? r.numerator+'/'+r.denominator+' bước' : 'Chưa có mẫu số'));
  box.append(head);
  if(valid && r.numerator>0){
    const track=make('div',undefined,'track'),fill=make('div',undefined,'fill');
    track.setAttribute('aria-hidden','true');
    fill.style.width=Math.min(100,Math.max(0,r.percent))+'%';
    track.append(fill);
    box.append(track);
  }
  const outside=r.not_evaluated??r.not_defined;
  if(outside>0)box.append(make('small',outside+' bước ngoài mẫu tính.'));
  $('rates').append(box);
}
function recommendation(title,detail){const target=$('recommendations');if(!target)return;const n=make('section',undefined,'recommendation');n.append(make('h3',title),make('p',detail));target.append(n);}
function rows(){if(!report)return;const filter=$('technique').value;$('steps').replaceChildren();const cmdLabels={completed:'Hoàn tất',failed:'Đã kết thúc · có lỗi',error:'Lỗi',not_run:'Chưa chạy',running:'Đang chạy',pending:'Đang chờ',dispatched:'Đã gửi'};const behLabels={endpoint_reported:'Endpoint báo đã thực hiện',corroborated:'Đã đối chứng độc lập',unknown:'Chưa kiểm chứng',not_verified:'Chưa kiểm chứng'};for(const s of report.expected_reality?.steps||[]){const techniques=s.expected?.technique_ids||[];if(filter&&!techniques.includes(filter))continue;const tr=make('tr'),name=report.steps?.find(x=>x.index===s.index)?.name;cell(tr,`${s.index}. ${name||'Bước thực thi'}\n${techniques.join(' · ')||'Chưa có mapping'}`);cell(tr,cmdLabels[s.command_status]||s.command_status||'Chưa xác minh');const expected=s.expected?.telemetry;cell(tr,expected?.alternatives?.map(x=>`${x.channel} / ${x.event_id}`).join('\n')||(expected?.criterion==='at_least_one_correlated_process_launch'?'Khởi chạy tiến trình Windows':'Chưa định nghĩa'));cell(tr,s.telemetry_matched?'Có bằng chứng phù hợp':s.telemetry_evaluable?'Chưa thấy bằng chứng phù hợp':'Chưa đủ điều kiện đánh giá');cell(tr,number(s.correlated_alert_count));cell(tr,behLabels[s.behavior_status]||'Chưa kiểm chứng');$('steps').append(tr);}if(!$('steps').children.length){const tr=make('tr'),td=make('td','Chưa có bước phù hợp để đối chiếu.');td.colSpan=6;tr.append(td);$('steps').append(tr);}}
function evidence(){if(!report)return;const term=$('search').value.toLowerCase();const events=(report.evidence||[]).filter(e=>JSON.stringify(e).toLowerCase().includes(term));const pages=Math.max(1,Math.ceil(events.length/20));page=Math.min(page,pages-1);$('evidence').replaceChildren();for(const e of events.slice(page*20,(page+1)*20)){const tr=make('tr');cell(tr,when(e.timestamp));cell(tr,`${e.rule?.id??'—'} / ${e.rule?.level??'—'}\n${e.rule?.description||''}`);cell(tr,`${e.source?.channel||e.source?.location||'—'}\nEvent ${e.source?.event_id??'—'}`);cell(tr,e.test_marker?'Bản ghi kiểm thử':e.correlation?.ambiguous===false?`Đã liên kết · ${corrLabels[e.correlation.method]||e.correlation.method}`:'Chỉ khớp máy/thời gian');cell(tr,`${e.index||'—'}\n${e.document_id||'—'}`);$('evidence').append(tr);}if(!events.length){const tr=make('tr'),td=make('td','Không có bằng chứng phù hợp với bộ lọc.');td.colSpan=5;tr.append(td);$('evidence').append(tr);}$('evidence-count').textContent=`${events.length} tài liệu trong báo cáo đã lưu · Không phải tổng raw logs.`;$('page').textContent=`${page+1} / ${pages}`;$('previous').disabled=page===0;$('next').disabled=page+1>=pages;}
function dashboard(r){
 const c=r.collection||{},n=r.counts_v2||{};
 const statuses={queued:'Đang chuẩn bị',collecting:'Đang thu thập',watching_execution:'Đang theo dõi execution',waiting_ingest:'Chờ log đến muộn',complete:'Đã thu thập',degraded:'Thu thập chưa đầy đủ',not_collected:'Chưa thu thập'};
 $('status-strip').replaceChildren(make('span',statuses[c.status]||'Chưa xác minh','status-pill'+(activeCollection.includes(c.status)?' live':'')),make('span',c.mode==='alerts_only'?'Nguồn: chỉ có cảnh báo':c.mode==='alerts_and_archives'?'Nguồn: cảnh báo và log chi tiết':'Nguồn chưa xác minh','status-pill'),make('span','Cập nhật: '+when(r.generated_at),'status-pill'),make('span',executionSummary(r),'status-pill'));
 $('refresh').disabled=refreshing||r.execution_id!==$('execution').value||activeCollection.includes(c.status);
 $('alert-chart').replaceChildren();
 const total=n.candidate_alert_documents,linked=n.correlated_alert_documents;
 if(Number.isFinite(total)&&Number.isFinite(linked)&&total>=linked&&total>0){
  const wrap=make('div',undefined,'distribution'),ring=make('div',undefined,'donut'),center=make('div',undefined,'donut-center');
  ring.style.background=`conic-gradient(#9674da ${linked/total*360}deg,#e6e9ef 0deg)`;
  ring.setAttribute('role','img');ring.setAttribute('aria-label',`${linked} trên ${total} alert đã tương quan`);
  center.append(make('strong',number(total)),make('small','CẢNH BÁO'));ring.append(center);
  const legend=make('div',undefined,'legend');
  for(const [label,count,cls] of [['Gắn với phiên này',linked,''],['Chưa gắn với phiên',total-linked,' neutral']]){const row=make('div',undefined,'legend-row');row.append(make('span',undefined,'dot'+cls),make('span',label),make('strong',number(count)));legend.append(row);}
  wrap.append(ring,legend);$('alert-chart').append(wrap);
 }else $('alert-chart').append(make('div',total===0?'Chưa có alert trong kết quả thu thập.':'Chưa đủ dữ liệu để phân nhóm cảnh báo.','empty-chart'));
 const counts=new Map(),seen=new Set();
 for(const e of r.evidence||[]){if(!String(e.index||'').startsWith('wazuh-alerts-')||!e.rule?.id)continue;const key=JSON.stringify([e.index,e.document_id]);if(seen.has(key))continue;seen.add(key);const old=counts.get(e.rule.id)||{count:0,label:e.rule.description||'Không có mô tả'};old.count++;counts.set(e.rule.id,old);}
 $('rule-chart').replaceChildren();const list=[...counts.entries()].sort((a,b)=>b[1].count-a[1].count).slice(0,5),max=list[0]?.[1].count||1;
 for(const [id,item] of list){const row=make('div',undefined,'rule-row'),head=make('div',undefined,'rule-label'),label=make('span',`${id} · ${item.label}`);label.title=label.textContent;head.append(label,make('strong',number(item.count)));const track=make('div',undefined,'track'),fill=make('div',undefined,'fill');fill.style.width=item.count/max*100+'%';track.append(fill);row.append(head,track);$('rule-chart').append(row);}
 if(!list.length)$('rule-chart').append(make('div','Chưa có rule để thống kê.','empty-chart'));
}

function render(r){const prevStatus=lastCollectionStatus.get(r.execution_id),nextStatus=r.collection?.status;if(prevStatus&&activeCollection.includes(prevStatus)&&nextStatus&&!activeCollection.includes(nextStatus)){toast(nextStatus==='complete'?'Đã hoàn tất thu thập telemetry.':'Thu thập telemetry: '+(collectionLabels[nextStatus]||nextStatus),nextStatus==='complete'?'good':'warn');}if(nextStatus)lastCollectionStatus.set(r.execution_id,nextStatus);report=r;window.SOCReportSnapshot=r;dashboard(r);$('report').hidden=false;const c=r.collection||{},n=r.counts_v2||{},comp=r.expected_reality||{},o=r.operations||{};$('scenario-name').textContent=scenarioName(r);$('target').textContent=`${r.target?.host||'Mục tiêu'} · ${r.target?.ip||'Chưa xác minh'}`;$('mode').textContent=({alerts_only:'Chỉ cảnh báo',alerts_and_archives:'Cảnh báo và sự kiện gốc'}[c.mode]||'Chưa xác minh nguồn');$('window').textContent=`Cửa sổ sự kiện: ${when(c.window?.start)} – ${when(c.window?.end)}`;$('provenance').textContent=`Mã phiên ${r.execution_id} · Định danh: ${identityKinds[c.identity_policy?.kind]||'Chưa xác minh'}`;$('cards').replaceChildren();metric('Kết quả thực thi',executionSummary(r),'Kết quả lệnh được tách khỏi bằng chứng cảnh báo SOC.');metric('Cảnh báo cùng máy và thời điểm',number(n.candidate_alert_documents),'Tìm thấy trên cùng máy trong khoảng thời gian này; có thể gồm hoạt động khác.');metric('Cảnh báo gắn với phiên này',number(n.correlated_alert_documents),'Gắn theo máy và thời gian của phiên; chưa chứng minh phát hiện đúng hành vi.');$('rates').replaceChildren();rate('Hoàn tất lệnh',comp.execution_completion);rate('Thao tác có log phù hợp',comp.telemetry_coverage);rate('Thao tác có quy tắc cảnh báo',comp.alert_coverage);$('operations').replaceChildren();for(const [label,value] of [['Survey',o.survey_seconds],['Scenario',o.scenario_seconds],['Thực thi',o.execution_seconds],['Thu thập',o.collection_seconds]]){$('operations').append(make('dt',label),make('dd',typeof value==='number'?value.toFixed(2)+' s':'Chưa xác minh'));}for(const [label,value] of [['Số truy vấn',number(o.query_count)],['Scenario token đã ghi nhận',number(o.ai_actual_tokens)+(o.ai_actual_complete===false?', chưa đầy đủ':'')],['Request thiếu usage',number(o.ai_unknown_usage_requests)],['Survey token',number(o.survey_ai_actual_tokens)]])$('operations').append(make('dt',label),make('dd',value));const selected=$('technique').value;$('technique').replaceChildren(make('option','Tất cả kỹ thuật'));$('technique').firstChild.value='';for(const id of [...new Set((comp.steps||[]).flatMap(s=>s.expected?.technique_ids||[]))].sort()){const opt=make('option',id);opt.value=id;$('technique').append(opt);}if([...$('technique').options].some(x=>x.value===selected))$('technique').value=selected;rows();evidence();if ($('recommendations')) $('recommendations').replaceChildren();if(r.assessment)recommendation('Diễn giải bằng chứng',r.assessment.explanation+' Số cảnh báo khởi chạy tiến trình: '+r.assessment.process_launch_alerts+'. Tag MITRE trong cảnh báo: '+(r.assessment.rule_technique_tags?.join(', ')||'chưa có')+'.');if(c.identity_policy&&!c.identity_policy.verified)recommendation('Xác minh danh tính của phiên','Đối chiếu agent ID, IP và khoảng hiệu lực với bằng chứng tại thời điểm thực thi. Danh tính API hiện tại không đủ để gán lại alert lịch sử.');if(n.raw_event_count==null)recommendation('Phạm vi dữ liệu thu thập','Nguồn hiện tại chưa cung cấp số sự kiện gốc. Đánh giá dựa trên cảnh báo hiện có và ghi rõ phần log không quan sát được.');for(const step of r.insights?.steps||[])for(const action of step.actions||[])recommendation('Bước '+step.index+' · '+((step.techniques||[]).join(', ')||'Chưa có mapping'),action);for(const [id,file] of [['json','report.json'],['markdown','report.md']]){const execution=$('execution').value;if(!validId(execution)||r.execution_id!==execution){$(id).hidden=true;$(id).removeAttribute('href');$(id).removeAttribute('download');continue;}$(id).href=`/api/executions/${execution}/telemetry/${file}`;$(id).download=execution+'_'+file;$(id).hidden=false;}const errCode=c.error?.code;if(c.error)$('message').textContent='Thu thập gặp lỗi: '+(errorLabels[errCode]||errCode||c.error.message||(typeof c.error==='string'?c.error:'Chưa rõ'));else if(c.truncated)$('message').textContent='Kết quả đã chạm giới hạn thu thập; độ bao phủ chưa đầy đủ.';else if(c.ingest_pending)$('message').textContent='Đang chờ log đồng bộ…';window.dispatchEvent(new CustomEvent('soc-report',{detail:r}));}
async function load(){if(stream){stream.close();stream=null;}const id=$('execution').value,v=++version;report=null;$('report').hidden=true;$('refresh').disabled=true;for(const name of ['json','markdown']){$(name).hidden=true;$(name).removeAttribute('href');$(name).removeAttribute('download');}if(!validId(id)){$('message').textContent='Chưa có phiên thực thi để báo cáo.';return;}$('message').textContent='Đang đọc báo cáo đã lưu…';try{const r=await get(`/api/executions/${id}/telemetry`);if(v!==version)return;if(r.execution_id!==id)throw Error('Báo cáo không khớp phiên đã chọn.');$('message').textContent='';render(r);history.replaceState(null,'','?execution='+id);stream=new EventSource(`/api/executions/${id}/telemetry/stream`);stream.onopen=()=>{if(v===version&&$('message').textContent==='Kết nối tạm gián đoạn; đang kết nối lại…')$('message').textContent='';};stream.addEventListener('report',event=>{if(v!==version)return;try{const next=JSON.parse(event.data);if(next.execution_id!==id)throw Error('Mismatched execution');$('message').textContent='';render(next);if(!activeCollection.includes(next.collection?.status)&&stream){stream.close();stream=null;}}catch(_){$('message').textContent='Không đọc được bản cập nhật báo cáo.';}});stream.onerror=()=>{if(v===version)$('message').textContent='Kết nối tạm gián đoạn; đang kết nối lại…';};}catch(e){if(v===version)$('message').textContent=e.message;}}
$('refresh').onclick=async()=>{
 const id=$('execution').value,v=version;
 if(refreshing||!validId(id)||report?.execution_id!==id||activeCollection.includes(report.collection?.status))return;
 const btn=$('refresh'),prevText=btn.textContent;
 refreshing=true;btn.disabled=true;btn.textContent='Đang gửi yêu cầu…';
 try{
  const meta=await get('/api/meta');
  if(v!==version)return;
  const response=await fetch(`/api/executions/${id}/telemetry/refresh`,{method:'POST',headers:{'Content-Type':'application/json','X-Survey-Token':meta.token},body:'{}'});
  if(!response.ok)throw Error('Không yêu cầu được thu thập lại telemetry (HTTP '+response.status+').');
  if(v===version){const msg='Đã gửi yêu cầu thu thập lại telemetry. Trạng thái cập nhật theo báo cáo thực tế.';$('message').textContent=msg;toast(msg,'info');if(report)lastCollectionStatus.set(report.execution_id,'queued');}
 }catch(e){if(v===version){$('message').textContent=e.message;toast(e.message,'bad');}}
 finally{refreshing=false;btn.textContent=prevText||'Thu thập lại telemetry';btn.disabled=report?.execution_id!==$('execution').value||activeCollection.includes(report?.collection?.status);}
};
const closeStream=()=>{if(stream){stream.close();stream=null;}};
window.addEventListener('beforeunload',closeStream);
window.addEventListener('pagehide',closeStream);
$('execution').onchange=()=>{page=0;load();};$('reload').onclick=load;$('technique').onchange=rows;$('search').oninput=()=>{page=0;evidence();};$('previous').onclick=()=>{page--;evidence();};$('next').onclick=()=>{page++;evidence();};$('print').onclick=()=>window.print();
get('/api/telemetry/diagnostic').then(d=>{$('health').textContent=`API: ${d.api_health==='available'?'Đã xác thực':d.api_health==='credentials_missing'?'Thiếu thông tin đăng nhập':d.api_health||'Chưa kiểm tra'} · Indexer HTTP: ${d.http_status??'Chưa kiểm tra'} · Agent: ${d.current_identity?.id||'Chưa xác minh'} · Kiểm tra lúc ${when(d.checked_at)}`;}).catch(e=>{$('health').textContent=e.message;});
get('/api/executions').then(data=>{const requested=new URLSearchParams(location.search).get('execution');$('execution').replaceChildren();const items=[...(data.items||[])].filter(e=>validId(e.id)).sort((a,b)=>Number(b.state==="completed")-Number(a.state==="completed"));const nameCounts=new Map();for(const e of items){const name=scenarioName(e);nameCounts.set(name,(nameCounts.get(name)||0)+1);}for(const e of items){const name=scenarioName(e),host=e.target?.host&&e.target?.ip?`${e.target.host} · ${e.target.ip}`:e.target?.ip||e.target_ip||e.target?.host||'Phiên',suffix=nameCounts.get(name)>1?` · ${e.id.slice(0,8)}`:'';const opt=make('option',`${name} · ${host} · ${when(e.created_at)} · ${executionSummary(e)}${suffix}`);opt.value=e.id;$('execution').append(opt);}if(requested&&[...$('execution').options].some(o=>o.value===requested))$('execution').value=requested;load();}).catch(e=>{$('message').textContent=e.message;});
})();
