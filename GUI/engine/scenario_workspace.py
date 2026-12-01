"""Reuse and inventory of local plans. No model calls or command dispatch."""
import hashlib
import copy
import json
import shutil
import uuid

from . import scenario_bridge as bridge
from .runner import save
from .survey import now


def items():
    """Join stored plans to execution evidence without changing historical artifacts."""
    from . import scenario_execution as execution
    runs=execution.history(limit=None)
    result=[]
    for path in bridge.OUTPUTS.glob('*/job.json'):
        if path.is_symlink() or path.parent.is_symlink():continue
        job=bridge.read(path,{})
        plan=path.parent/'scenario_plan.yml'
        if job.get('deleted_at') or job.get('status')!='completed' or not plan.is_file() or plan.is_symlink():continue
        ident=job['id']; related=[x for x in runs if x.get('scenario_job_id')==ident]
        refs=[]
        for run in related:
            report_path=bridge.ROOT/'telemetry_reports'/run['id']/'report.json'
            report=bridge.read(report_path,{}) if not report_path.is_symlink() else {}
            counts=report.get('counts_v2',{})
            refs.append({'id':run['id'],'state':run['state'],'created_at':run.get('created_at'),
                         'has_report':bool(report),'linked_alerts':counts.get('correlated_alert_documents'),
                         'report_url':'/report.html?execution='+run['id'] if report else None})
        result.append({'job_id':ident,'name':bridge.plan_name_of(path.parent) or job.get('text','Kịch bản'),
            'created_at':job.get('created_at'),'target_ip':job.get('target_ip'),
            'saved':(bridge.ROOT/'scenario_library'/(ident+'.json')).is_file(),
            'origin':'imported' if job.get('planning_engine')=='imported_yaml' else 'generated',
            'sha256':hashlib.sha256(plan.read_bytes()).hexdigest(),'executions':refs,
            'completed_runs':sum(x['state']=='completed' for x in refs),
            'reports':sum(x['has_report'] for x in refs),
            'with_alerts':any((x['linked_alerts'] or 0)>0 for x in refs)})
    return sorted(result,key=lambda x:x.get('created_at') or '',reverse=True)


def save_bundle(identifier):
    """Index a saved version and report references; never copy secrets or raw logs."""
    row=next((x for x in items() if x['job_id']==identifier),None)
    if not row:raise ValueError('Kịch bản không còn khả dụng.')
    folder=bridge.ROOT/'scenario_packages'/identifier
    if any(p.is_symlink() for p in (folder,*folder.parents)):raise ValueError('Invalid package path')
    folder.mkdir(parents=True,exist_ok=True)
    plan=bridge.directory(identifier)/'scenario_plan.yml'
    version=folder/'versions'/row['sha256'];version.mkdir(parents=True,exist_ok=True)
    target=version/'scenario.yaml'
    if target.is_symlink():raise ValueError('Invalid package file')
    if target.exists() and target.read_bytes()!=plan.read_bytes():raise ValueError('Version mismatch')
    if not target.exists():target.write_bytes(plan.read_bytes())
    save(folder/'metadata.json',dict(row,updated_at=now(),original_job_id=identifier))
    save(folder/'runs.json',{'executions':row['executions'],'note':'References to original evidence, not a copy of logs.'})
    return {'path':'scenario_packages/'+identifier,'version':row['sha256']}


def independent_indices(context):
    from .execution_context import is_inventory_command
    keep=[]
    if context.get('blockers') or context.get('policy',{}).get('planning_scope')!=['endpoint']:return keep
    for row in context['steps']:
        ex=row.get('executor') or {};record=row.get('record') or {};step=row['step']
        if (not row['blockers'] and is_inventory_command(ex.get('command')) and
            not any(ex.get(k) for k in ('payloads','uploads','cleanup','parsers','variations','code')) and
            not record.get('ability',{}).get('requirements') and not step.get('parameters')):
            keep.append(step['step_index'])
    return keep


def compatible(identifier,config):
    from . import scenario_execution as execution
    from .execution_context import REVIEWED_INVENTORY
    context=execution.context_for(identifier,config)
    candidates=[]
    for row in items():
        if row['target_ip']!=context['profile']['address'] or row['job_id']==identifier:continue
        raw=(bridge.directory(row['job_id'])/'scenario_plan.yml').read_text(encoding='utf-8')
        if not any(ability_id in raw for ability_id in REVIEWED_INVENTORY):continue
        # Only advertise read-only inventory alternatives from known source commands.
        try:
            other=execution.context_for(row['job_id'],config)
            if independent_indices(other) and len(independent_indices(other))==len(other['steps']):
                candidates.append(row)
        except (ValueError,OSError):continue
        if len(candidates)>=5:break
    return {'alternatives':candidates,'independent_indices':independent_indices(context),
            'note':'Phương án thay thế là kiểm kê chỉ đọc, không tương đương mọi kỹ thuật của kế hoạch ban đầu. Chỉ hiển thị kế hoạch; không tự thực thi.'}


def subset_plan(context,identifier,indices):
    from .scenario_execution import REVIEWED_INVENTORY_BLOCKERS
    selected=[copy.deepcopy(x['step']) for x in context['steps'] if x['step']['step_index'] in indices]
    if not selected:raise ValueError('Không có bước kiểm kê độc lập đủ điều kiện. Không tự bỏ qua dependency.')
    plan=copy.deepcopy(context['plan']);plan['id']=str(uuid.UUID(identifier))
    plan['name']='Kiểm kê độc lập · '+plan['name']
    plan['atomic_ordering']=[x['ability_id'] for x in selected]
    for i,step in enumerate(selected,1):step.update(step_index=i,readiness='needs_information')
    plan['metadata']['steps']=selected
    plan['metadata']['readiness']='needs_information'
    plan['metadata']['blockers']=sorted(REVIEWED_INVENTORY_BLOCKERS)
    return plan


def subset(identifier,config,*,file_demo=False):
    from . import scenario_execution as execution
    ctx=execution.context_for(identifier,config)
    keep=independent_indices(ctx)
    if not keep and not file_demo:raise ValueError('Không có bước độc lập được hỗ trợ để tách. Hãy chọn phương án tương thích.')
    new=uuid.uuid4().hex
    if file_demo:
        from .file_lifecycle import compose
        plan=compose(ctx,new)['plan']
    else:plan=subset_plan(ctx,new,keep)
    parent=bridge.directory(identifier)
    if (parent/'reused_plan.json').exists():raise ValueError('Chọn kế hoạch gốc để tách bước, không lồng kế hoạch con.')
    folder=bridge.directory(new);folder.mkdir(parents=True)
    for artifact in ctx['artifacts']:
        if artifact['file']=='scenario_plan.yml':continue
        source=parent/artifact['file'];dest=folder/artifact['file']
        if parent.resolve() not in source.resolve().parents or source.is_symlink():raise ValueError('Invalid artifact path')
        dest.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(source,dest)
    request=bridge.read(parent/'request.json',{})
    for name in ('target_profile.json','planning_target.json','policy.json','provenance.json'):
        save(folder/name,bridge.read(parent/name,{}))
    save(folder/'request.json',dict(request,text=plan['description'] if file_demo else 'Chỉ chạy các bước kiểm kê độc lập của '+identifier,max_steps=6 if file_demo else len(keep),scope=['endpoint']))
    save(folder/'reused_plan.json',{'parent':identifier,'parent_plan_sha256':hashlib.sha256((parent/'scenario_plan.yml').read_bytes()).hexdigest(),
         'indices':keep,'skipped':[x['step']['step_index'] for x in ctx['steps'] if x['step']['step_index'] not in keep],
         'kind':'file_lifecycle_v1' if file_demo else 'independent_inventory_v1'})
    (folder/'scenario_plan.yml').write_text(json.dumps(plan,ensure_ascii=False,indent=2),encoding='utf-8')
    save(folder/'result.json',{'steps':6 if file_demo else len(keep),'llm_called':False,'status':'completed','source_job_id':identifier})
    save(folder/'job.json',{'id':new,'status':'completed','created_at':now(),'target_id':ctx['profile']['id'],
        'target_ip':ctx['profile']['address'],'text':plan['name'],'planning_engine':'file_demo' if file_demo else 'deterministic_subset','mode':'plan_only','execution_authorized':False})
    return {'job_id':new,'kept':keep,'skipped':[x['step']['step_index'] for x in ctx['steps'] if x['step']['step_index'] not in keep],
            'llm_called':False,'message':'Đã tạo bản kế hoạch con. Xem lại và xác nhận trước khi chạy.'}


def derived_context(identifier,config):
    from . import scenario_execution as execution
    folder=bridge.directory(identifier);spec=bridge.read(folder/'reused_plan.json',{})
    parent=bridge.directory(spec.get('parent'))
    if (parent/'reused_plan.json').exists():raise ValueError('Không tạo chuỗi kế hoạch con lồng nhau.')
    if spec.get('kind') not in ('independent_inventory_v1','file_lifecycle_v1'):raise ValueError('Unsupported derived plan')
    if hashlib.sha256((parent/'scenario_plan.yml').read_bytes()).hexdigest()!=spec['parent_plan_sha256']:raise ValueError('Kế hoạch nguồn đã đổi.')
    ctx=execution.context_for(spec['parent'],config)
    keep=spec['indices']
    if spec['kind']=='file_lifecycle_v1':
        from .file_lifecycle import compose
        ctx=compose(ctx,identifier);expected=ctx['plan'];rows=ctx['steps']
    else:
        if not keep or not set(keep)<=set(independent_indices(ctx)):raise ValueError('Bước được chọn không còn độc lập/hợp lệ.')
        expected=subset_plan(ctx,identifier,keep)
        rows=[copy.deepcopy(x) for x in ctx['steps'] if x['step']['step_index'] in keep]
    if json.loads((folder/'scenario_plan.yml').read_text())!=expected:raise ValueError('Kế hoạch con đã bị sửa ngoài bộ chuyển đổi.')
    for row,step in zip(rows,expected['metadata']['steps']):row['step']=step
    ctx['steps']=rows;ctx['plan']=expected
    ctx['artifacts']=[x for x in ctx['artifacts'] if x['file']!='scenario_plan.yml']
    ctx['artifacts'].append({'file':'scenario_plan.yml','sha256':hashlib.sha256((folder/'scenario_plan.yml').read_bytes()).hexdigest()})
    # Runtime checks also verify these copied artifacts against the pinned parent.
    for artifact in ctx['artifacts']:
        if artifact['file']=='scenario_plan.yml':continue
        source=parent/artifact['file'];dest=folder/artifact['file']
        if not dest.exists() or hashlib.sha256(dest.read_bytes()).hexdigest()!=artifact['sha256']:
            raise ValueError('Kế hoạch con thiếu artifact nguồn: '+artifact['file'])
    ctx['artifacts'].append({'file':'reused_plan.json','sha256':hashlib.sha256((folder/'reused_plan.json').read_bytes()).hexdigest()})
    return ctx
