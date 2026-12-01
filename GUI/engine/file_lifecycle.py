"""Six bounded local-file exercises. No registry, persistence, network or arbitrary paths."""
import copy
import hashlib
import json
import re
from pathlib import Path

NAMES=['Tạo ba file mẫu','Đọc file và tính SHA-256','Thêm dòng TRAINING','Sao chép file mẫu','Đổi tên bản sao','Dọn dẹp và kiểm tra']
ROLES=['setup','test','test','test','test','cleanup']
IDS=['file-lifecycle-'+str(i) for i in range(1,7)]


def commands(identifier):
    if not re.fullmatch('[a-f0-9]{32}',identifier):raise ValueError('Invalid file namespace')
    prefix=r'''$ErrorActionPreference='Stop'
$run='RUNID'
$base='C:\SOC-Lab\FileLifecycle'
$dir=Join-Path $base $run
$allowed=@('sample1.txt','sample2.txt','sample3.txt','copy.txt','renamed.txt','.owner')
function SafePath($p) {
  if(Test-Path -LiteralPath $p) {
    $x=Get-Item -LiteralPath $p -Force
    if(($x.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Reparse point refused'}
  }
}
foreach($p in @('C:\','C:\SOC-Lab',$base,$dir)){SafePath $p}
function CheckOwner {
  SafePath (Join-Path $dir '.owner')
  if((Get-Content -LiteralPath (Join-Path $dir '.owner') -Raw) -ne $run){throw 'Owner mismatch'}
  foreach($x in @(Get-ChildItem -LiteralPath $dir -Force)) {
    SafePath $x.FullName
    if($x.PSIsContainer -or $x.Name -notin $allowed -or $x.Length -gt 4096){throw 'Unexpected file or size'}
  }
}
'''.replace('RUNID',identifier)
    bodies=[r'''
if(Test-Path -LiteralPath $dir){throw 'Namespace already exists; use a new plan'}
New-Item -ItemType Directory -Path $dir -Force | Out-Null
SafePath $dir
[IO.File]::WriteAllText((Join-Path $dir '.owner'),$run)
foreach($i in 1..3){[IO.File]::WriteAllText((Join-Path $dir ('sample'+$i+'.txt')),('TRAINING '+$run+' sample '+$i))}
CheckOwner
$facts=@{files=3;namespace=$dir}
''',r'''
CheckOwner
$hashes=@{}
foreach($i in 1..3){$f=Join-Path $dir ('sample'+$i+'.txt');$hashes[$i]=(Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash}
$facts=@{hashes=$hashes;files=3}
''',r'''
CheckOwner
$f=Join-Path $dir 'sample1.txt'
$before=(Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash
[IO.File]::AppendAllText($f,"`nTRAINING append")
$after=(Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash
if($before -eq $after){throw 'Content unchanged'}
$facts=@{before=$before;after=$after;changed=$true}
''',r'''
CheckOwner
$f=Join-Path $dir 'sample1.txt';$dest=Join-Path $dir 'copy.txt'
if(Test-Path -LiteralPath $dest){throw 'Destination exists'}
[IO.File]::Copy($f,$dest,$false)
$same=(Get-FileHash -LiteralPath $f).Hash -eq (Get-FileHash -LiteralPath $dest).Hash
if(-not $same){throw 'Hash mismatch'}
$facts=@{hash_matched=$same}
''',r'''
CheckOwner
$src=Join-Path $dir 'copy.txt';$dest=Join-Path $dir 'renamed.txt'
if(Test-Path -LiteralPath $dest){throw 'Destination exists'}
$before=(Get-FileHash -LiteralPath $src).Hash
[IO.File]::Move($src,$dest)
$same=$before -eq (Get-FileHash -LiteralPath $dest).Hash
if(-not $same -or (Test-Path -LiteralPath $src)){throw 'Rename failed'}
$facts=@{hash_matched=$same;old_name_absent=$true}
''',r'''
CheckOwner
foreach($name in @('sample1.txt','sample2.txt','sample3.txt','copy.txt','renamed.txt')) {
  $p=Join-Path $dir $name
  if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Force}
}
Remove-Item -LiteralPath (Join-Path $dir '.owner') -Force
[IO.Directory]::Delete($dir,$false)
if(Test-Path -LiteralPath $dir){throw 'Namespace remains'}
$facts=@{namespace_removed=$true}
''']
    return [prefix+body+f"\n@{{kind='file_lifecycle_v1';run_id=$run;step={i};ok=$true;facts=$facts}} | ConvertTo-Json -Depth 5 -Compress\n" for i,body in enumerate(bodies,1)]


def compose(parent,identifier):
    """A new plan and pinned local sources, preserving only verified target evidence."""
    if not parent['evidence'].get('verified') or 'endpoint' not in parent['evidence'].get('scope',[]):raise ValueError('Cần Survey endpoint có bằng chứng hợp lệ.')
    allowed_stale={'Checkpoint/input/code fingerprint đã đổi; cần phiên bản mới hoặc revalidation.','Catalog đã thay đổi từ khi sinh plan.'}
    if any(problem not in allowed_stale for problem in parent.get('blockers',[])):
        raise ValueError('Bằng chứng target/nguồn không toàn vẹn; không tạo demo từ hồ sơ này.')
    if parent['profile'].get('os',{}).get('name','').lower().find('windows')<0:raise ValueError('Demo file yêu cầu Windows.')
    context=copy.deepcopy(parent);plan=context['plan'];plan['id']=str(__import__('uuid').UUID(identifier))
    plan['name']='Vòng đời file mẫu · 6 bước';plan['description']='Thao tác file mẫu trong namespace riêng; không phải phát hiện ransomware.'
    plan.pop('objective',None);plan['tags']=['training','file-lifecycle']
    plan['metadata']={'schema_version':'1.0','request_id':identifier,'target_id':parent['profile']['id'],'mode':'plan_only',
        'goal':plan['description'],'selection':{'strategy':'compose_abilities','reason':'Deterministic bounded file adapter, no LLM-generated commands.','sources':[]},
        'readiness':'needs_information','blockers':[],'assumptions':[], 'steps':[],
        'execution_context':{'planner':'atomic','agent_group':None,'agent_paw':None,'requirements':['Revalidate target and PowerShell before execution']},
        'limitations':['Endpoint output is not an independent SOC detection verdict.','File-read and rename telemetry depend on sensors and policy.']}
    revision=hashlib.sha256(Path(__file__).read_bytes()).hexdigest();rows=[]
    for i,command in enumerate(commands(identifier),1):
        source={'kind':'caldera_ability','id':IDS[i-1],'location':'engine/file_lifecycle.py','revision':revision}
        step={'role':ROLES[i-1], 'behavior_verification':['Parse file_lifecycle_v1 JSON; validate run_id, step and step-specific facts.'],
              'expected_telemetry':[{'source':'Windows process/script events','observable':'Execution of bounded PowerShell file exercise','availability':'unknown'},
                                    {'source':'Wazuh FIM / file telemetry','observable':'Scoped file activity when configured; file read may not be recorded','availability':'unknown'}],
              'baseline':['Fresh namespace; fail if it already exists.'],
              'cleanup_and_rollback':['Step 6 deletes only this run-owned namespace; interrupted runs require scoped cleanup review.'],
              'health_checks':['Verify file sizes, owner marker and absence of reparse points.']}
        step.update(step_index=i,ability_id=IDS[i-1],name=NAMES[i-1],technique_ids=[],executor={'platform':'windows','name':'psh','privilege':None},
                    readiness='needs_information',parameters={},prerequisites=[],sources=[source],reason='Bounded training file operation; '+ROLES[i-1])
        executor={'platform':'windows','name':'psh','command':command,'timeout':30,'cleanup':[],'payloads':[],'parsers':[]}
        record={'canonical_id':IDS[i-1],'provenance':source,'namespace_id':identifier,
                'ability':{'name':NAMES[i-1],'privilege':None,'requirements':[],'executors':[executor]}}
        rows.append({'step':step,'record':record,'executor':executor,'blockers':[]})
    plan['atomic_ordering']=IDS[:];plan['metadata']['steps']=[r['step'] for r in rows]
    plan['metadata']['readiness']='needs_information';plan['metadata']['blockers']=['Revalidate runner identity, executor availability and privilege before execution']
    plan['metadata']['selection']['sources']=[r['record']['provenance'] for r in rows]
    context['steps']=rows;context['policy']['planning_scope']=['endpoint'];context['policy']['max_steps']=6
    context['blockers']=[] # This plan uses its own bounded sources, not the parent abilities.
    return context


def reviewed(record,executor):
    try:
        index=IDS.index(record['canonical_id'])
        return (record['provenance']['revision']==hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
                and executor['command']==commands(record['namespace_id'])[index]
                and executor['platform']=='windows' and executor['name']=='psh')
    except (ValueError,KeyError,TypeError):return False
