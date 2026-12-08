"""Deterministic, explicit-confirmation execution controller. No LLM or implicit resume."""
import base64
import copy
import hashlib
import ipaddress
import json
import re
import socket
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit, urlencode

from . import scenario_bridge as bridge
from .execution_context import is_inventory_command, is_reviewed_inventory, is_reviewed_fixed, fixed_case_for_steps, REVIEWED_INVENTORY
from .runtime_fixed_cases import CASE_SCOPE
from .survey import api_for, now
from .runner import save, operation_terminal
from .lifecycle import InstanceLock, pending_recovery, endpoint_activity_path, endpoint_runner_path
from .llm import redact

VERSION='caldera_execution_v1'
LOCK=threading.RLock()
THREADS={}
TERMINAL={'completed','failed','stopped','blocked'}
RECOVERY={'confirmed','registering','creating_operation','running','stop_requested','recovery_required'}
FILES={'execution_request.json','execution_preflight.json','execution_manifest.json','operation-summary.json','execution_result.json','execution_validation.json','execution_expected.json'}
SECRET=re.compile(r'(?i)(password|passwd|secret|cookie|authorization|credential|api[_-]?key|access[_-]?token|session[_-]?(?:id|token))')
COMPACT='include=id&include=name&include=state&include=group&include=host_group.paw'

# Blockers that the reviewed fixed-case sources are known to carry from the
# deterministic requirement assessment; the per-case runtime checks below
# replace the generic command adapter for exactly these pinned sources.
FIXED_BLOCKERS_EXACT = {
    'Manual review source effects, baseline, health checks and cleanup/rollback; absence of cleanup commands is not proof none is needed',
    'Required privilege is unspecified in catalog; manual review',
    'Revalidate runner identity, executor availability and privilege before execution',
}
FIXED_BLOCKER_PREFIXES = {
    'EP-01': (),
    'EP-02': ('Required path was not surveyed: ',
              'Verify filesystem existence/access and cleanup scope for source path '),
    'EP-03': ('Required path was not surveyed: ',
              'Verify filesystem existence/access and cleanup scope for source path ',
              'Verify demo receiver availability, bounds and receipt capture at execution time',
              'Resolve telemetry.network for ', 'Resolve telemetry.process for '),
    'WEB-01': ('Resolve telemetry.web for ', 'Resolve telemetry.network for ',
               'No application-attributed web telemetry observation',
               'Application location has not been observed',
               'Resolve application association before checking endpoint, method, parameters or authentication',
               'Survey session is historical; obtain and verify execution session reference separately',
               'Resolve and validate execution cookie/session file reference; no Survey secret is transferred',
               'Verify application security level required by source: ',
               'Module has no observed forms; review request method/parameters',
               'Obtain fresh CSRF token through approved execution session; Survey stores names/presence only',
               'Observed form action differs from source endpoint; verify routing before execution',
               'Required path was not surveyed: ',
               'Verify filesystem existence/access and cleanup scope for source path ',
               ('Required module ', ' has no observed form contract')),
    'WEB-02': ('Resolve telemetry.web for ', 'Resolve telemetry.network for ',
               'No application-attributed web telemetry observation',
               'Application location has not been observed',
               'Resolve application association before checking endpoint, method, parameters or authentication',
               'Survey session is historical; obtain and verify execution session reference separately',
               'Resolve and validate execution cookie/session file reference; no Survey secret is transferred',
               'Verify application security level required by source: ',
               'Module has no observed forms; review request method/parameters',
               'Obtain fresh CSRF token through approved execution session; Survey stores names/presence only',
               'Observed form action differs from source endpoint; verify routing before execution',
               'Required path was not surveyed: ',
               'Verify filesystem existence/access and cleanup scope for source path ',
               ('Required module ', ' has no observed form contract')),
}
SHARED_BLOCKER_PREFIXES = ('Resolve conflicting Survey evidence for ', 'Observation time unknown for ',
                           'Review Survey stale/truncated/error gaps; unobserved is not absent',
                           'Resolve telemetry.network for ', 'Resolve telemetry.process for ',
                           'Resolve required parameter ')


def fixed_blockers_allowed(blockers, case):
    rules = FIXED_BLOCKER_PREFIXES.get(case, ()) + SHARED_BLOCKER_PREFIXES
    for blocker in blockers:
        if blocker in FIXED_BLOCKERS_EXACT:
            continue
        if any((blocker.startswith(rule[0]) and blocker.endswith(rule[1])) if isinstance(rule, tuple)
               else blocker.startswith(rule) for rule in rules):
            continue
        return False
    return True


def receiver_config(config):
    """Typed receiver config; origin must be a LAN address of this host."""
    value = config.get('demo_receiver') or {}
    if not value.get('enabled'):
        return None
    try:
        port = int(value['port'])
        host = str(value['host'])
        beacon = str(value['beacon_path'])
        exfil = str(value['exfil_path'])
        if not 1 <= port <= 65535 or ipaddress.ip_address(host).version != 4:
            return None
        if not all(path.startswith('/') and len(path) < 128 for path in (beacon, exfil)):
            return None
        origin = 'http://' + host + ':' + str(port)
        return {'host': host, 'port': port, 'origin': origin, 'beacon_path': beacon, 'exfil_path': exfil,
                'max_beacon': min(16, int(value.get('max_beacon', 8))),
                'max_exfil': min(8, int(value.get('max_exfil', 3))),
                'max_bytes': min(1_048_576, int(value.get('max_bytes', 65536)))}
    except (KeyError, ValueError, TypeError):
        return None


# Read-only discovery commands pinned in FIXED_SOURCES. They touch no lab
# namespace and no URL, so the per-case path/URL scope rules below do not
# apply to them; the revision pin (is_reviewed_fixed) is the actual gate.
RECON_COMMANDS = frozenset((
    'tasklist',
    'powershell.exe get-service',
    'systeminfo && reg query hklm\\system\\currentcontrolset\\services\\disk\\enum',
    'get-wmiobject -class win32_useraccount',
    'get-process',
    'whoami',
    'ipconfig /all && netsh interface show interface && arp -a && nbtstat -n && net config',
    'netstat -ano && net use && net sessions 2>nul',
    'net share',
))


def fixed_command_scope_ok(command, target, config, case):
    """Per-case runtime scope checks on the pinned command text."""
    lowered = command.casefold()
    if re.search(r'(?i)(password|pwd)\s*[:=]\s*["\x27]?(?![$(])[A-Za-z0-9!@%^&*]{4,}', command):
        return False  # no inline literal secret values, even in pinned sources
    if ' '.join(command.split()).casefold() in RECON_COMMANDS:
        return True
    if case == 'EP-02':
        paths = re.findall(r'[A-Za-z]:\\[^\s"\x27;|]+', command)
        return bool(paths) and all(p.casefold().startswith('c:\\soc-lab\\ep02\\') for p in paths)
    if case == 'EP-03':
        rc = receiver_config(config)
        if not rc:
            return False
        # URL allowlist is the hard bound; per-step shapes carry their own
        # in-source hard bounds (seq markers for heartbeats, 64KB check in the
        # payload-prep source).
        urls = re.findall(r'https?://[^\s"\x27<>]+', command)
        if 'ep03_beacon' in lowered or 'demo/exfil' in lowered:
            if not urls:
                return False
            allowed = {rc['origin'] + rc['beacon_path'], rc['origin'] + rc['exfil_path']}
            for url in urls:
                if url.rstrip('.,;') not in allowed:
                    return False
            return True
        # exfil-prep writes the payload locally: lab namespace path only.
        paths = re.findall(r'[A-Za-z]:\\[^\s"\x27;|]+', command)
        return bool(paths) and all(p.casefold().startswith('c:\\soc-lab\\ep03\\') for p in paths)
    if case in ('WEB-01', 'WEB-02'):
        urls = re.findall(r'https?://[^\s"\x27<>]+', command)
        if not urls:
            return False
        host = str(target).casefold()
        scopes = {entry.get('port'): entry for entry in (config.get('web_scope_by_target') or {}).get(str(target), [])
                  if str(entry.get('port', '')).isdigit()}
        for url in urls:
            u = urlsplit(url)
            if (u.hostname or '').casefold() != host:
                return False
            if scopes and u.port not in scopes:
                return False  # URL phải dùng đúng cổng web đã khai trong profile/scope
            path = u.path.rstrip('/')
            if not (path == '/dvwa' or path.startswith('/dvwa/')):
                return False
        for helper in re.findall(r'[A-Za-z]:\\[^\s"\x27;|]+', command):
            if not helper.casefold().startswith('c:\\soc-lab\\'):
                return False
        return True
    if case == 'EP-01':
        return True
    return False


def apply_bindings(command, parameters, config, target, origins):
    """Fill #{placeholder}s with survey-bound values; config-approved values
    only for the lab resources Survey cannot observe. Every substituted value
    is re-checked against typed scope before the command is hashed."""
    placeholders = sorted(set(re.findall(r'#' + '{' + '([\w.]+)' + '}', command or '')))
    if not placeholders:
        return command
    approved = config.get('approved_bindings') or {}
    rc = receiver_config(config)
    values = {}
    for name in placeholders:
        value = (parameters or {}).get(name)
        if value in (None, ''):
            value = approved.get(name)
            if value in (None, ''):
                raise ValueError('Tham so chua resolve tu Survey/config: ' + name)
        value = str(value)
        if len(value) > 256 or any(ord(c) < 32 for c in value) or any(c in value for c in ('<', '>', '^')):
            raise ValueError('Gia tri tham so khong hop le: ' + name)
        if name == 'base_url':
            u = urlsplit(value)
            if u.scheme not in ('http', 'https') or (u.hostname or '') != str(target):
                raise ValueError('base_url khong trung target da ghim: ' + value)
            if (u.scheme, u.hostname, u.port) not in origins:
                raise ValueError('base_url chua co trong profile Survey da ghim: ' + value)
        elif name == 'receiver_url':
            if not rc or value.rstrip('/') != rc['origin']:
                raise ValueError('receiver_url khac origin da duyet: ' + value)
        elif name in ('lab_dir', 'exfil_dir', 'session_dir', 'login_file', 'xss_verifier'):
            expected = approved.get(name)
            if not expected or value != str(expected) or not value.upper().startswith('C:\\SOC-LAB\\'):
                raise ValueError('Thu muc lab khac gia tri da duyet: ' + name)
        values[name] = value
    out = command
    for name, value in values.items():
        out = out.replace('#{' + name + '}', value)
    if re.search(r'#' + '{', out):
        raise ValueError('Van con placeholder chua thay sau khi ap bindings')
    return out


def fixed_parameters_resolvable(command, parameters, config):
    """Every placeholder has a survey value or approved config value, and every
    parameter key is used by the command."""
    placeholders = set(re.findall(r'#' + '{' + '([\w.]+)' + '}', command or ''))
    keys = set((parameters or {}).keys())
    approved = set((config.get('approved_bindings') or {}).keys())
    if not placeholders:
        return not keys
    if not keys <= placeholders:
        return False
    bound = (parameters or {})
    for name in placeholders:
        value = bound.get(name)
        if value in (None, '') and name not in approved:
            return False
    return True



def origins_from_profile(profile):
    observed=[sp.get('url') for sp in profile.get('services',[]) if sp.get('url')]
    observed += [a.get('base_url') for sp in profile.get('services',[]) for a in sp.get('applications',[]) if a.get('base_url')]
    return {(urlsplit(u).scheme,urlsplit(u).hostname,urlsplit(u).port) for u in observed}


def receiver_bind_probe(config, attempts=9, delay=1.0):
    """Bind-probe the receiver port; a previous run's listener shutdown may
    briefly overlap this preview, so retry for a few seconds before failing."""
    rc = receiver_config(config)
    if not rc:
        return 'demo_receiver chưa cấu hình hoặc tắt'
    last = None
    for _ in range(max(1, attempts)):
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # Match the receiver server's allow_reuse_address semantics; a probe
        # without SO_REUSEADDR false-fails on TIME_WAIT client sockets.
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind((rc['host'], rc['port']))
            probe.listen(1)
            return None
        except OSError as error:
            last = str(error)
        finally:
            probe.close()
        time.sleep(delay)
    return last or 'receiver bind thất bại'


def sha(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()


def age(timestamp):
    value=datetime.fromisoformat(timestamp.replace('Z','+00:00'))
    if value.tzinfo is None:raise ValueError('Timestamp thiếu múi giờ.')
    return (datetime.now(timezone.utc)-value).total_seconds()


def policy(config):
    p=dict(config.get('scenario_execution') or {})
    return {'preview_ttl_seconds':min(900,max(30,int(p.get('preview_ttl_seconds',300)))),
            'survey_max_age_seconds':min(259200,max(60,int(p.get('survey_max_age_seconds',259200)))),
            'agent_max_age_seconds':min(300,max(30,int(p.get('agent_max_age_seconds',180)))),
            'timeout_seconds':min(3600,max(60,int(p.get('timeout_seconds',900)))),
            'max_output_bytes':min(65536,max(1024,int(p.get('max_output_bytes',16384))))}


def storage():
    root=bridge.ROOT/'executions'
    if any(p.is_symlink() for p in (root,*root.parents)):raise ValueError('Invalid execution storage.')
    return root


def folder(identifier):
    if not isinstance(identifier,str) or not re.fullmatch('[a-f0-9]{32}',identifier):raise ValueError('Invalid execution ID.')
    path=storage()/identifier
    if path.is_symlink():raise ValueError('Execution symlink refused.')
    return path


def read(identifier):
    value=bridge.read(folder(identifier)/'execution_result.json')
    if not value:raise ValueError('Không tìm thấy lượt thực thi.')
    value['files']=sorted(name for name in FILES if (folder(identifier)/name).is_file() and not (folder(identifier)/name).is_symlink())
    return value


def write(value):
    with LOCK:
        previous=bridge.read(folder(value['id'])/'execution_result.json',{})
        if previous.get('stop_requested_at'):
            value['stop_requested_at']=previous['stop_requested_at']
            if value['state'] in ('confirmed','registering','creating_operation','running'):value['state']='stop_requested'
        value['updated_at']=now();save(folder(value['id'])/'execution_result.json',{k:v for k,v in value.items() if k!='files'})
        from . import audit_stream, execution_telemetry
        try:
            audit_stream.transition('execution',value,previous)
            before={r.get('index'):(r.get('state'),r.get('link_id')) for r in previous.get('steps',[])}
            for step in value.get('steps',[]):
                if before.get(step.get('index'))!=(step.get('state'),step.get('link_id')):
                    audit_stream.emit('execution',execution_id=value['id'],scenario_id=value.get('scenario_job_id'),
                        operation_id=value.get('operation_id'),link_id=step.get('link_id'),
                        ability_id=next((m.get('execution_ability_id') for m in value.get('mapping',[]) if m.get('index')==step.get('index')),None),
                        target=value.get('target',{}).get('ip'),paw=value.get('target',{}).get('paw'),
                        phase='step_'+str(step.get('index')),status=step.get('state'),
                        evidence_refs=['execution/'+value['id']])
        except (OSError,ValueError):
            value['audit_status']='unavailable'
            save(folder(value['id'])/'execution_result.json',{k:v for k,v in value.items() if k!='files'})
        # Open reporting at confirmation; reporting never dispatches an operation.
        if (value.get('state') == 'confirmed' and previous.get('state') != 'confirmed') or (value.get('state') in TERMINAL and previous.get('state') not in TERMINAL and value.get('operation_id')):
            try:execution_telemetry.enqueue(value['id'])
            except (OSError,ValueError):pass



def safe_text(value,limit=65536):
    text=redact(value,limit=limit)
    text=re.sub(r'(?i)((?:password|passwd|secret|cookie|authorization|credential|api[_-]?key|access[_-]?token|session[_-]?(?:id|token))\s*[\"\x27]?\s*[:=]\s*)[^\r\n,;}]+',r'\1[REDACTED]',text)
    text=re.sub(r'(https?://)[^/@\s]+:[^/@\s]+@',r'\1[REDACTED]@',text)
    return text[:limit]


def clean(value):
    """Persist only bounded, redacted public values; secret-bearing commands are blocked."""
    if isinstance(value,dict):return {k:('[REDACTED]' if SECRET.search(str(k)) else clean(v)) for k,v in value.items()}
    if isinstance(value,list):return [clean(x) for x in value[:200]]
    if isinstance(value,str):return safe_text(value)
    return value


def history(scenario_id=None,limit=100):
    rows=[]
    for p in storage().glob('*/execution_result.json'):
        if p.is_symlink() or p.parent.is_symlink():continue
        item=bridge.read(p,{})
        if item and (scenario_id is None or item['scenario_job_id']==scenario_id):rows.append(item)
    result=sorted(rows,key=lambda v:v['created_at'],reverse=True)
    return result[:limit] if limit else result


def pending(target_ip=None, exclude=None):
    return [r for r in history(limit=None) if r['id']!=exclude and r['state'] in RECOVERY and (target_ip is None or r.get('target',{}).get('ip')==target_ip)]


def reconcile_finished_sessions(target_ip, config):
    """Only recover a stopped worker with a terminal operation and no outstanding links.

    This never stops, resumes, or dispatches an operation. Failed/unknown outcomes
    remain failed/unknown; restoration of the original agent group is audited.
    """
    with LOCK:
        for value in pending(target_ip):
            worker = THREADS.get(value['id'])
            if value['state'] != 'recovery_required' or (worker and worker.is_alive()):
                continue
            if not value.get('operation_id') or value.get('stop_requested_at'):
                continue
            try:
                api = api_for(config)
                op = get_execution_operation(api, value)
                ensure_members(value, op)
                if not operation_terminal(api, op):
                    continue
                links = api.call('operations/'+op['id']+'/links')
                validate_links(value, links)
                if any(not link.get('finish') and link.get('status') not in (-2, -5) for link in links):
                    continue
                reconcile(value['id'], config)
            except Exception:
                # Leave the journal and endpoint lock intact on uncertain evidence.
                continue


def initialize():
    # Local journal only. Never POST, PATCH, resume or dispatch on service start.
    for value in history(limit=None):
        if value['state'] in RECOVERY:
            value.update(state='recovery_required',error='GUI khởi động lại. Đối soát; không tự tiếp tục operation.')
            write(value)


def context_for(identifier,config,*,allow_library=False):
    src=bridge.directory(identifier)
    try:
        job=bridge.public(identifier)
    except ValueError:
        lib_entry = bridge.read(bridge.ROOT/'scenario_library'/(identifier+'.json')) if allow_library else None
        raw_job = bridge.read(src/'job.json')
        plan_file = src/'scenario_plan.yml'
        if not (lib_entry and raw_job and raw_job.get('status')=='completed' and plan_file.is_file() and not plan_file.is_symlink()):
            raise
        if hashlib.sha256(plan_file.read_bytes()).hexdigest() != lib_entry.get('sha256'):
            raise ValueError('Kế hoạch trong kho khác với file nguồn đã lưu.') from None
        job = raw_job
    if job['status']!='completed':raise ValueError('Kịch bản chưa sinh hoàn tất.')
    if (src/'reused_plan.json').is_file():
        from .scenario_workspace import derived_context
        return derived_context(identifier,config)
    root=Path(config.get('scenario_root') or '/home/soc/build_scenario_agent').resolve()
    if not job.get('deleted_at'):
        bridge.checked_download(src,'scenario_plan.yml')
    for path in src.rglob('*'):
        if path.is_symlink():raise ValueError('Input/artifact symlink refused.')
    if (src/'scenario_plan.yml').stat().st_size>2_000_000:raise ValueError('Plan quá lớn.')
    try:
        result=subprocess.run([str(root/'.venv/bin/python'),'-B',str(Path(__file__).with_name('execution_context.py')),str(root),str(src)],capture_output=True,timeout=25)
    except (OSError,subprocess.TimeoutExpired):
        raise ValueError('Không đọc/kiểm tra được Scenario runtime trong thời gian cho phép.') from None
    if result.returncode or len(result.stdout)>4_000_000:raise ValueError('Không kiểm tra được schema/hash/context của plan; cần tạo lại hoặc revalidation.')
    return json.loads(result.stdout)


def get404(api,path):
    try:return api.call(path)
    except HTTPError as error:
        if error.code==404:return None
        raise


def operations(api):
    return api.call('operations?'+COMPACT)


def get_operation(api, identifier, *, reviewed_inventory=False):
    if reviewed_inventory:
        # This CALDERA API omits nested fields requested by dot-separated names.
        fields = 'include=id&include=name&include=state&include=group&include=host_group&include=adversary'
        return api.call('operations/' + identifier + '?' + fields)
    # Fixed/reviewed-fixed cases validate host_group paws and adversary
    # atomic_ordering; dot-separated includes are silently omitted by this
    # CALDERA API, so fetch the full object for those runs.
    return api.call('operations/' + identifier)


def get_execution_operation(api, value):
    steps = value['preflight']['steps']
    reviewed_inventory = bool(steps) and all(
        (step.get('runner_evidence') or {}).get('privilege_policy') == 'reviewed_local_inventory'
        for step in steps
    )
    return get_operation(api, value['operation_id'], reviewed_inventory=reviewed_inventory)


def execution_command(executor):
    source=executor['command']
    if executor['name']=='psh':
        encoded=base64.b64encode(source.encode('utf-16le')).decode('ascii')
        return 'powershell.exe -NoProfile -NonInteractive -OutputFormat Text -EncodedCommand '+encoded+'; exit $LASTEXITCODE'
    return source


def command_blockers(command,target):
    errors=[]
    if not isinstance(command,str) or not command.strip() or len(command)>16000:return ['Lệnh nguồn rỗng/quá lớn.']
    if SECRET.search(command):errors.append('Lệnh chứa credential/cookie/secret; chưa có kênh cấp secret an toàn.')
    if re.search(r'#\{|PathToAtomicsFolder|<[^>]*(?:target|path|host)[^>]*>',command,re.I):errors.append('Placeholder chưa resolve; không tự thay shell.')
    for url in re.findall(r'https?://[^\s\"\x27<>]+',command,re.I):
        if urlsplit(url).hostname!=target:errors.append('URL nguồn nằm ngoài target đã ghim.')
    for addr in re.findall(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])',command):
        try:
            if str(ipaddress.ip_address(addr)) not in (target,'127.0.0.1'):errors.append('Địa chỉ nguồn nằm ngoài target đã ghim.')
        except ValueError:errors.append('Địa chỉ nguồn không hợp lệ.')
    # This first adapter intentionally supports only standalone commands, not
    # arbitrary filesystem/process/service mutations whose scope cannot be proven.
    if re.search(r'(?i)\b(remove-item|del|erase|rm|format|shutdown|reboot|stop-service|stop-process|taskkill|copy-item|move-item|new-item|set-content|add-content|out-file|set-itemproperty|invoke-expression|invoke-command|start-process|start-bitstransfer|new-object)\b|\.CreationTime\s*=|\b(?:curl|wget)\b.*(?:--output|\s-o\s)|\b(?:cmd(?:\.exe)?)\b.*\s/[ck]\s|(?:>>|\s>\s)',command):
        errors.append('Tác động ghi/xóa/chạy nội dung hoặc tài nguyên động chưa có adapter phạm vi xác minh; bước này chưa hỗ trợ.')
    readonly=r'(?:Get-Process|Get-Service|Get-NetTCPConnection|Get-NetUDPEndpoint|Get-ComputerInfo|Get-HotFix|Get-NetIPAddress|Get-NetRoute|Get-NetAdapter|Get-DnsClientCache|Get-LocalUser|Get-LocalGroup|Get-Printer|systeminfo|whoami|hostname|ipconfig|netstat|tasklist|uname|id|ps|ss|ip)'
    lines=[line.strip() for line in command.splitlines() if line.strip() and not line.strip().startswith('#')]
    for line in lines:
        http=re.fullmatch(r'(?i)curl(?:\.exe)?\s+(https?://[^\s\"\x27;|&`$<>]+)',line)
        inventory=re.fullmatch(r'(?i)'+readonly+r'(?:\s+[a-z0-9_./:,= -]+)?',line)
        if not http and not inventory:
            errors.append('Cú pháp ngoài tập lệnh discovery/HTTP GET tĩnh đã hỗ trợ; cần adapter có type/phạm vi riêng.')
    if not lines:errors.append('Không có câu lệnh được hỗ trợ.')
    return list(dict.fromkeys(errors))


REVIEWED_INVENTORY_BLOCKERS = {
    'Manual review source effects, baseline, health checks and cleanup/rollback; absence of cleanup commands is not proof none is needed',
    'Required privilege is unspecified in catalog; manual review',
    'Revalidate runner identity, executor availability and privilege before execution',
}


def preflight(identifier,config,api=None,context=None,exclude=None):
    started=time.monotonic()
    ctx=context if context is not None else context_for(identifier,config)
    api=api or api_for(config);rules=policy(config)
    api.deadline=time.monotonic()+45
    plan=ctx['plan'];profile=ctx['profile'];target=profile['address'];scope=ctx['policy']['planning_scope']
    errors=list(ctx['blockers']);warnings=[];rows=[]
    plan_case = fixed_case_for_steps(ctx['steps'])
    from .file_lifecycle import reviewed as reviewed_file_source, IDS as FILE_IDS
    file_case = ([x['step']['ability_id'] for x in ctx['steps']]==FILE_IDS and all(reviewed_file_source(x.get('record'),x.get('executor')) for x in ctx['steps']))
    policy_mode = (config.get('execution_policy') or 'reviewed_only')
    open_policy = policy_mode == 'open'
    receiver = None
    if plan_case == 'EP-03':
        receiver = receiver_config(config)
        if not receiver:
            errors.append('EP-03 cần cấu hình demo_receiver hợp lệ (origin LAN của .164).')
        else:
            probe = receiver_bind_probe(config)
            if probe:
                errors.append('Receiver demo chưa sẵn sàng: '+probe)
    if not any(ipaddress.ip_address(target) in ipaddress.ip_network(n) for n in config['allowed_networks']):errors.append('Target ngoài allowlist.')
    meta=plan['metadata']
    execution_mode = meta.get('execution_mode')
    independent_steps = execution_mode == 'independent_steps'
    if execution_mode not in (None, 'fail_fast', 'independent_steps'):
        errors.append('execution_mode không hợp lệ.')
    if not ctx['evidence'].get('verified'):errors.append('Thiếu evidence integrity Survey v2.')
    else:
        try:
            if not -60<=age(ctx['evidence']['finished_at'])<=rules['survey_max_age_seconds']:errors.append('Survey quá cũ theo chính sách; khảo sát lại và sinh phiên bản mới.')
        except (ValueError,KeyError):errors.append('Survey thiếu timestamp hợp lệ.')
        if not set(scope).issubset(ctx['evidence'].get('scope',[])):errors.append('Scope khác Survey đã ghim.')
    if pending(target,exclude):errors.append('Endpoint có execution đang chạy/cần phục hồi.')
    if any(r.get('target_ip') in (None,target) for r in pending_recovery(bridge.ROOT/'outputs')):errors.append('Survey có journal cần phục hồi.')
    agents=api.call('agents?include=paw&include=host&include=platform&include=group&include=last_seen&include=trusted&include=executors&include=privilege&include=host_ip_addrs')
    hostname=(profile.get('os',{}).get('hostname') or '').lower()
    matches=[a for a in agents if target in a.get('host_ip_addrs',[]) and a.get('host','').lower()==hostname]
    agent=matches[0] if len(matches)==1 else None
    heartbeat_current = False
    if agent is None:errors.append('Không xác định được duy nhất paw từ IP và hostname đã ghim.')
    else:
        if not agent.get('trusted'):errors.append('Sandcat không trusted.')
        try:
            heartbeat_current = -60 <= age(agent['last_seen']) <= rules['agent_max_age_seconds']
            if not heartbeat_current:errors.append('Heartbeat Sandcat quá cũ.')
        except (ValueError,KeyError):errors.append('Thiếu heartbeat hợp lệ.')
        busy=[op['id'] for op in operations(api) if not operation_terminal(api, op) and (op.get('group') in ('',None,agent.get('group')) or any(a['paw']==agent['paw'] for a in op.get('host_group',[])))]
        if busy:errors.append('Paw đang thuộc operation chưa kết thúc: '+', '.join(busy))
    planners=api.call('planners?include=id&include=name')
    planners=[p for p in planners if p['name']=='atomic']
    planner=planners[0] if len(planners)==1 else None
    if not planner:errors.append('Không xác định được duy nhất planner atomic.')
    api.call('sources?include=id&include=name')
    reviewed_count = 0
    for item in ctx['steps']:
        step=item['step'];record=item['record'];ex=item['executor'];blocked=list(item['blockers'])
        reviewed_inventory = is_reviewed_inventory(record, ex)
        reviewed_fixed = is_reviewed_fixed(record, ex)
        reviewed_file = file_case and reviewed_file_source(record,ex)
        prerequisites = copy.deepcopy(step.get('prerequisites', []))
        runner_evidence = None
        if (record and ex and not item['blockers'] and ctx['evidence'].get('verified')
                and agent and agent.get('trusted') is True and heartbeat_current
                and (reviewed_inventory or reviewed_fixed or reviewed_file or is_inventory_command(ex.get('command')) or open_policy)
                and ex['platform'] == agent.get('platform')
                and ex['name'] in agent.get('executors', [])):
            runner_evidence = {
                'source': 'caldera_agent_api', 'paw': agent['paw'],
                'platform': ex['platform'], 'executor': ex['name'],
                'observed_privilege': agent.get('privilege'),
            }
            for condition in prerequisites:
                if (condition.get('status') == 'unknown'
                        and condition.get('condition') == 'survey.executors:' + agent['paw']):
                    condition['status'] = 'verified'
                    condition['verification_source'] = 'caldera_agent_api'
        for condition in prerequisites:
            if condition.get('status')!='verified':
                # Open policy keeps the mechanical gates above but treats
                # plan_only manual-review prerequisites as audit-only context:
                # they stay in the plan artifact, never surface as noise.
                if not open_policy:
                    blocked.append('Điều kiện chưa xác minh: '+condition['condition'])
        if step.get('parameters') and not (reviewed_fixed and plan_case and fixed_parameters_resolvable(str((ex or {}).get('command') or ''), step.get('parameters'), config)):
            # Open policy enforces placeholders that actually occur in the
            # dispatched command; extra binding keys for absent placeholders
            # are informational (assessment may bind optional variants).
            params_resolved = False
            if open_policy:
                cmd_text = str((ex or {}).get('command') or '')
                in_cmd = set(re.findall(r'#\{([\w.]+)\}', cmd_text))
                params_resolved = fixed_parameters_resolvable(
                    cmd_text, {k: v for k, v in (step.get('parameters') or {}).items() if k in in_cmd}, config)
            if not params_resolved:
                blocked.append('Tham số chưa có type/binding adapter được chứng minh; không chèn vào shell/facts.')
        if record and ex:
            ability=record['ability'];command=str(ex.get('command') or '')
            receiver_urls = set()
            if reviewed_fixed and plan_case == 'EP-03':
                rc = receiver_config(config)
                if rc:
                    receiver_urls = {rc['origin']+rc['beacon_path'], rc['origin']+rc['exfil_path']}
            if not reviewed_inventory and not reviewed_fixed and not reviewed_file and not open_policy:
                blocked += command_blockers(command, target)
            preview_cmd = None
            if reviewed_fixed:
                try:
                    preview_cmd = apply_bindings(command, step.get('parameters') or {}, config, target, origins_from_profile(profile))
                except ValueError as error:
                    blocked.append('Tham số chưa resolve được lúc preflight: ' + str(error))
                if preview_cmd is not None and not fixed_command_scope_ok(preview_cmd, target, config, plan_case):
                    blocked.append('Lệnh nguồn fixed case vượt phạm vi đã ghim của case '+str(plan_case)+'.')
            check_cmd = preview_cmd if (reviewed_fixed and preview_cmd is not None) else command
            if re.search(r'https?://',check_cmd,re.I) and 'web' not in scope and not receiver_urls and not open_policy:
                blocked.append('Bước web ngoài planning scope.')
            observed=[s.get('url') for s in profile.get('services',[]) if s.get('url')]
            observed += [a.get('base_url') for s in profile.get('services',[]) for a in s.get('applications',[]) if a.get('base_url')]
            origins={(urlsplit(u).scheme,urlsplit(u).netloc) for u in observed}
            for u in re.findall(r'https?://[^\s\"\x27<>]+',check_cmd,re.I):
                rc_origin = (receiver_config(config) or {}).get('origin')
                if rc_origin and u.startswith(rc_origin):continue
                if receiver_urls and u.rstrip('.,;') in receiver_urls:continue
                if (urlsplit(u).scheme,urlsplit(u).netloc) not in origins:blocked.append('Web origin/port chưa có trong profile Survey đã ghim.')
            if not re.search(r'https?://',check_cmd,re.I) and 'endpoint' not in scope and not open_policy:blocked.append('Bước endpoint ngoài planning scope.')
            if ex.get('code') or ex.get('language') or not command:blocked.append('Executor code/build chưa hỗ trợ.')
            if ex.get('name') not in ('psh','cmd','sh','bash'):blocked.append('Loại executor chưa hỗ trợ.')
            if ex.get('name')!='psh' and '\n' in command:blocked.append('Lệnh nhiều dòng ngoài psh chưa có transport bảo toàn.')
            if not open_policy:
                if ability.get('requirements') or ex.get('payloads') or ex.get('uploads') or ex.get('parsers') or ex.get('variations'):
                    blocked.append('Dependency/payload/parser/variation cần adapter riêng; chưa thể xác minh tự động.')
                if ex.get('cleanup'):blocked.append('Cleanup nguồn có tác động chưa có adapter điều kiện/phạm vi; không tự thực thi rollback.')
            if agent:
                if ex['platform']!=agent['platform'] or ex['name'] not in agent['executors']:blocked.append('Agent thiếu platform/executor.')
                privilege=str(ability.get('privilege') or '').lower()
                if privilege in ('elevated','administrator','admin','system','root') and str(agent.get('privilege','')).lower() not in ('elevated','system','root'):blocked.append('Agent thiếu quyền của ability nguồn.')
            live=get404(api,'abilities/'+record['canonical_id'])
            same=False
            if live:
                options=[e for e in live.get('executors',[]) if (e.get('platform'),e.get('name'))==(ex['platform'],ex['name'])]
                same=any(all((e.get(k) or None)==(ex.get(k) or None) for k in ('command','code','payloads','cleanup','parsers','timeout')) for e in options)
            registration='matched' if same else 'missing' if live is None else 'different'
        else:command='';ability={};registration='unresolved'
        required_privilege = ability.get('privilege')
        inventory_supported = (record and record['canonical_id'] not in REVIEWED_INVENTORY and is_inventory_command(command) and ex and ex.get('platform') == 'windows'
            and (ex.get('name') == 'psh' or (ex.get('name') == 'cmd' and not command.strip().lower().startswith('get-'))))
        fixed_ready = (reviewed_fixed and not blocked and not errors and plan_case is not None
                and runner_evidence is not None
                and str(runner_evidence['observed_privilege']).lower() == 'elevated'
                and required_privilege is None
                and step.get('readiness') in ('needs_information', 'ready')
                and meta.get('readiness') in ('needs_information', 'ready')
                and scope == CASE_SCOPE.get(plan_case, [])
                and fixed_blockers_allowed(meta.get('blockers', []), plan_case))
        inventory_ready = (not blocked and not errors and (reviewed_inventory or inventory_supported)
                and scope == ['endpoint'] and runner_evidence is not None
                and str(runner_evidence['observed_privilege']).lower() == 'elevated'
                and required_privilege is None
                and step.get('readiness') in ('needs_information', 'ready')
                and meta.get('readiness') in ('needs_information', 'ready')
                and set(meta.get('blockers', [])) <= REVIEWED_INVENTORY_BLOCKERS)
        step_revalidated = inventory_ready or fixed_ready
        if reviewed_file and not blocked and not errors and scope==['endpoint'] and runner_evidence is not None:
            step_revalidated=True
        if step_revalidated:
            reviewed_count += 1
            # This is a conservative dispatch policy, separate from source metadata.
            # Label matches the path that actually qualified: a step that passes the
            # reviewed-local-inventory gate keeps that label even when it is also a
            # pinned fixed-case source (legacy 3-step EP-01 stays one-clickable).
            required_privilege = None if reviewed_file else 'Elevated'
            runner_evidence['privilege_policy'] = ('bounded_file_lifecycle' if reviewed_file else 'reviewed_local_inventory' if inventory_ready
                                                   else 'reviewed_fixed_case')
        if open_policy and not blocked and not errors:
            reviewed_count += 1
            step_revalidated = True
            runner_evidence['privilege_policy'] = 'open_policy'
        if step.get('readiness') != 'ready' and not step_revalidated:
            if errors and (reviewed_inventory or reviewed_fixed or inventory_supported):
                blocked.append('Chờ kiểm tra lại sau khi xử lý điều kiện chung của phiên; chưa xác nhận readiness của bước.')
            else:
                blocked.append('Bước chưa có đủ bằng chứng prerequisite/nguồn đã kiểm chứng. Chọn ability đã được kiểm chứng hoặc bổ sung bằng chứng; không ép ready.')
        for b in blocked:errors.append('Bước '+str(step['step_index'])+': '+b)
        rows.append({'index':step['step_index'],'source_ability_id':step['ability_id'],'name':step['name'],
            'technique_ids':step.get('technique_ids',[]),'executor':step['executor'],'required_privilege':required_privilege,'catalog_privilege':ability.get('privilege'),'timeout_seconds':min(120,int(ex.get('timeout') or 60)) if ex else None,'parameters':clean(step.get('parameters',{})),
            'source':record['provenance'] if record else None,'command':('[REDACTED: secret-bearing source]' if SECRET.search(command) else command),
            'cleanup':clean(ex.get('cleanup',[])) if ex else [],'registration':registration,
            'registration_action':'create_private_verified_copy','impacts':step.get('reason',''),
            'prerequisites':clean(prerequisites),'runner_evidence':runner_evidence,'blockers':blocked})
    if not rows or reviewed_count != len(rows):
        if not open_policy:
            errors.extend('Plan blocker: '+str(b) for b in meta.get('blockers',[]))
            if meta.get('readiness')!='ready':errors.append('Readiness của plan chưa ready; cần phiên bản được revalidation, không dùng completed thay điều kiện thực thi.')
        else:
            warnings.append('Chính sách thực thi mở: mọi bước chỉ cần qua gate cơ học; plan blockers chỉ là thông tin đối chiếu.')
    else:
        warnings.append('Nguồn đã được kiểm tra theo adapter tương ứng; quyền yêu cầu được hiển thị riêng ở từng bước.')
    if any(s['executor']['name']=='psh' for s in rows):warnings.append('psh dùng PowerShell EncodedCommand UTF-16LE để bảo toàn script; có thể sinh alert Base64. Source được giữ để đối chiếu.')
    if open_policy:warnings.append('Chính sách thực thi MỞ: mọi ability trong kho được phép chạy theo plan đã xác nhận — bao gồm cả ability tác động cao (dump credential, tắt Defender…). Toàn bộ 실행 nằm trên target lab đã ủy quyền.')
    warnings.append('Telemetry/detection chưa xác minh; operation finished không chứng minh SOC phát hiện hay hành vi đã xảy ra.')
    target_info={'id':profile['id'],'ip':target,'host':profile.get('os',{}).get('hostname'),'paw':agent['paw'] if agent else None}
    binding={'independent_steps':independent_steps,'plan':sha(plan),'artifacts':ctx['artifacts'],'target':target_info,'scope':scope,'steps':rows,'policy':rules,'planner':planner,'adapter_sha256':sha({name:hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest() for name in ('scenario_execution.py','execution_context.py','execution_contracts.py','file_lifecycle.py','scenario_workspace.py')})}
    return clean({'schema_version':VERSION,'ready':not errors,'checked_at':now(),'duration_seconds':round(time.monotonic()-started,3),'target':target_info,'scope':scope,
        'plan_sha256':next((x['sha256'] for x in ctx['artifacts'] if x['file']=='scenario_plan.yml'),sha(plan)),
        'independent_steps':independent_steps,'binding_sha256':sha(binding),'survey':ctx['evidence'],'artifacts':ctx['artifacts'],'steps':rows,
        'planner':planner,'source_mode':'private_empty_no_inherited_facts','blockers':list(dict.fromkeys(errors)),
        'warnings':warnings,'policy':rules,'detection':'unknown','behavior_evidence':'not_evaluated',
        'fixed_case':'FILE-06' if file_case else plan_case,'receiver':({'origin':receiver['origin'],'beacon_path':receiver['beacon_path'],'exfil_path':receiver['exfil_path'],'checked_at':now()} if receiver else None)})


def preview(identifier,config,*,start_on_click=False,allow_library=False,independent_steps=None):
    ctx=context_for(identifier,config,allow_library=allow_library)
    if independent_steps is not None:
        if type(independent_steps) is not bool:raise ValueError('independent_steps must be boolean')
        ctx=copy.deepcopy(ctx)
        ctx['plan']['metadata']['execution_mode']='independent_steps' if independent_steps else 'fail_fast'
    reconcile_finished_sessions(ctx['profile']['address'],config)
    checked=preflight(identifier,config,context=ctx)
    if start_on_click and checked['ready'] and not (
        checked['scope'] == ['endpoint']
        and checked['steps']
        and all(step.get('runner_evidence') and (
                    is_inventory_command(step['command'])
                    or step['runner_evidence'].get('privilege_policy') == 'reviewed_local_inventory')
                for step in checked['steps'])
    ):
        checked['ready'] = False
        checked['blockers'].append('Chạy bằng một lần bấm chỉ hỗ trợ các bước kiểm kê cục bộ đã được xác minh.')
    plan = ctx.get('plan')
    title = plan.get('name') if isinstance(plan, dict) else None
    execution_id=uuid.uuid4().hex;path=folder(execution_id);path.mkdir(parents=True)
    value={'schema_version':VERSION,'id':execution_id,'scenario_job_id':identifier,'state':'ready' if checked['ready'] else 'blocked',
           'created_at':now(),'target':checked['target'],'plan_sha256':checked['plan_sha256'],'operation_id':None,
           'scenario_name':safe_text(' '.join(title.split()), 180) if isinstance(title, str) and title.strip() else None,
           'steps':[{'index':s['index'],'name':s['name'],'state':'not_run'} for s in checked['steps']],
           'execution_policy_override':independent_steps,'preflight':checked,'detection':'unknown','behavior_evidence':'not_evaluated','command_status':'not_run',
           'operation_url':None,'group_restored':False,'cleanup':'not_executed'}
    from .execution_contracts import validation, expected
    value['validation'] = validation(checked)
    save(path/'execution_validation.json', value['validation'])
    save(path/'execution_expected.json', expected(value))
    save(path/'execution_preflight.json',checked)
    save(path/'execution_plan.json',ctx['plan'])
    save(path/'execution_request.json',{'schema_version':VERSION,'scenario_job_id':identifier,'plan_sha256':checked['plan_sha256'],
        'target':checked['target'],'scope':checked['scope'],'idempotency_key':execution_id,'created_at':value['created_at']})
    write(value)
    if start_on_click and checked['ready']:
        return confirm(execution_id, {
            'confirmed': True, 'target_ip': value['target']['ip'],
            'plan_sha256': value['plan_sha256'],
        }, config)
    return value


def confirm(identifier,data,config):
    with LOCK:
        value=read(identifier)
        if value['state']!='ready':return value  # same ID is a retry, never a new operation
        if data.get('confirmed') is not True or data.get('target_ip')!=value['target']['ip'] or data.get('plan_sha256')!=value['plan_sha256']:
            raise ValueError('Xác nhận phải trùng IP và hash của preview; không nhận target/quyền thực thi từ client.')
        if age(value['created_at'])>value['preflight']['policy']['preview_ttl_seconds']:raise ValueError('Preview hết hạn; kiểm tra lại.')
        if pending(value['target']['ip'],identifier):raise ValueError('Endpoint đang bận/cần phục hồi.')
        value.update(state='confirmed',confirmed_at=now(),confirmation={'plan_sha256':value['plan_sha256'],'target':value['target'],'scope':value['preflight']['scope']})
        write(value)
        worker=threading.Thread(target=run,args=(identifier,config),daemon=True)
        THREADS[identifier]=worker;worker.start()
        return value


def stop(identifier,config=None):
    with LOCK:
        value=read(identifier)
        if value['state'] not in RECOVERY:raise ValueError('Execution không đang chạy/cần phục hồi.')
        value.update(state='stop_requested',stop_requested_at=now())
        write(value)
        # A restarted controller can process an explicit stop, never resume.
        worker=THREADS.get(identifier)
        if config is not None and (worker is None or not worker.is_alive()):return reconcile(identifier,config)
        return value


def _stop_operation(api,value):
    oid=value['operation_id']
    if not oid:return []
    op=get_execution_operation(api,value)
    if not operation_terminal(api,op):api.call('operations/'+oid,'PATCH',{'state':'paused'})
    links=api.call('operations/'+oid+'/links')
    validate_links(value,links)
    for link in links:
        if not link.get('collect') and not link.get('finish') and link['status'] not in (-2,-5):
            api.call('operations/'+oid+'/links/'+link['id'],'PATCH',{'status':-2})
    return api.call('operations/'+oid+'/links')


def validate_links(value,links):
    allowed={x['execution_ability_id'] for x in value['mapping']}
    for link in links:
        if link['paw']!=value['target']['paw'] or link['ability']['ability_id'] not in allowed:raise ValueError('Link ngoài paw/ability đã duyệt.')
        if link.get('cleanup'):raise ValueError('Cleanup link ngoài kế hoạch adapter hỗ trợ.')
        match=next(x for x in value['mapping'] if x['execution_ability_id']==link['ability']['ability_id'])
        raw=link.get('command','')
        expected=match['command_sha256']
        # API displays base64-encoded command. Validate the actual command before dispatch.
        try:plain=base64.b64decode(raw,validate=True).decode('utf-8')
        except (ValueError,UnicodeDecodeError):plain=raw
        if hashlib.sha256(plain.encode()).hexdigest()!=expected:raise ValueError('Lệnh link khác artifact đã duyệt.')
    ids=[l['ability']['ability_id'] for l in links]
    if len(ids)!=len(set(ids)):raise ValueError('Link trùng cho cùng bước; cần phục hồi.')


def restore_group(api,value):
    if not value.get('group_change_intent'):return
    a=api.call('agents/'+value['target']['paw'])
    if a['group']==value['temporary_group']:
        api.call('agents/'+a['paw'],'PATCH',{'group':value['original_group']})
        value['group_restored']=api.call('agents/'+a['paw'])['group']==value['original_group']
    elif a['group']==value['original_group']:value['group_restored']=True
    else:raise ValueError('Group đã bị bên khác đổi; không ghi đè.')


def locate_operation(api,value):
    matches=[o for o in operations(api) if o['name']==value['operation_name'] and o['group']==value['temporary_group']]
    if len(matches)!=1:raise ValueError('Không xác định duy nhất operation sau POST; không POST lại.')
    value['operation_id']=matches[0]['id'];write(value)
    return matches[0]


def reconcile(identifier,config):
    with LOCK:
        if identifier in THREADS and THREADS[identifier].is_alive():return read(identifier)
        value=read(identifier)
        if value['state'] not in RECOVERY:return value
        api=api_for(config)
        try:
            if not value.get('operation_id'):
                if not value.get('operation_post_intent'):
                    restore_group(api,value);value.update(state='failed',error='Chưa POST operation; không tự tiếp tục.')
                    write(value);return value
                locate_operation(api,value)
            op=get_execution_operation(api,value)
            ensure_members(value,op)
            if value.get('stop_requested_at'):
                links=_stop_operation(api,value)
                if any(l.get('collect') and not l.get('finish') for l in links):
                    value.update(state='recovery_required',error='Lệnh đã dispatch còn chạy; pause không hủy lệnh đó.')
                else:
                    if not operation_terminal(api,op):api.call('operations/'+op['id'],'PATCH',{'state':'finished'})
                    restore_group(api,value);value.update(state='stopped',command_status='stopped')
            elif operation_terminal(api, op):
                links=api.call('operations/'+op['id']+'/links');validate_links(value,links)
                if any(not link.get('finish') and link.get('status') not in (-2,-5) for link in links):
                    value.update(state='recovery_required',error='Operation kết thúc nhưng còn link chưa xác nhận kết thúc; giữ khóa endpoint.')
                    write(value);return value
                # Recovered output is not treated as verified success without collection.
                previous_error=value.get('error')
                restore_group(api,value);value.update(state='failed',error=previous_error or 'Operation đã kết thúc khi gián đoạn; kết quả cần đối chiếu thủ công.',command_status='unknown',
                    execution_ended_at=max((l['finish'] for l in links if l.get('finish')),default=value.get('finished_at') or now()),reconciliation={'checked_at':now(),'operation_state':op['state'],'links_terminal':True,'previous_error':previous_error},finished_at=value.get('finished_at') or now())
            else:value.update(state='recovery_required',error='Operation còn mở; không tự resume/dispatch. Có thể yêu cầu dừng rồi đối soát.')
        except Exception as error:value.update(state='recovery_required',error=redact(str(error)))
        write(value);return value


def ensure_members(value,op):
    if {a['paw'] for a in op.get('host_group',[])}!={value['target']['paw']} or op.get('group')!=value['temporary_group']:
        raise ValueError('Membership operation không đúng duy nhất paw đã duyệt.')


def assert_artifacts_unchanged(value):
    source=bridge.directory(value['scenario_job_id'])
    job=bridge.read(source/'job.json',{})
    if job.get('deleted_at') or job.get('status')!='completed':raise ValueError('Scenario bị xóa hoặc không còn completed.')
    for item in value['preflight']['artifacts']:
        path=bridge.checked_download(source,item['file'])
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest()!=item['sha256']:
            raise ValueError('Artifact/hash thay đổi trước dispatch: '+item['file'])


class StepCommandError(ValueError):
    pass


def continue_after_step_error(value):
    return value.get('preflight', {}).get('independent_steps', False) is True


def collect_results(api,value,links,config):
    independent = continue_after_step_error(value)
    validate_links(value,links)
    for row,match in zip(value['steps'],value['mapping']):
        matches=[l for l in links if l['ability']['ability_id']==match['execution_ability_id']]
        if not matches:continue
        link=matches[0]
        if (row.get('state')=='completed' or (independent and row.get('state')=='error')) and row.get('finished_at')==link.get('finish'):continue
        row.update(process_id=link.get('pid'),link_id=link['id'],state='dispatched' if link.get('collect') else 'pending',collected_at=link.get('collect'),finished_at=link.get('finish'))
        if not link.get('finish'):continue
        result=api.call('operations/'+value['operation_id']+'/links/'+link['id']+'/result')
        raw=result.get('result') or ''
        if len(raw)>policy(config)['max_output_bytes']*2:raise ValueError('Output quá lớn; không lưu raw response.')
        try:output=json.loads(base64.b64decode(raw,validate=True).decode('utf-8-sig'))
        except (ValueError,UnicodeDecodeError):raise ValueError('Kết quả executor thiếu/không hợp lệ.') from None
        if independent and (not isinstance(output, dict)
                or isinstance(output.get('exit_code'), bool)
                or not re.fullmatch(r'-?\d+', str(output.get('exit_code', '')))
                or not isinstance(link.get('status'), int) or link['status'] < 0):
            raise ValueError('Kết quả bước không xác định; không tiếp tục chế độ độc lập.')
        row.update(state='completed' if link['status']==0 and str(output.get('exit_code'))=='0' else 'error',exit_code=output.get('exit_code'),
                   stdout=safe_text(output.get('stdout',''),limit=policy(config)['max_output_bytes']),stderr=safe_text(output.get('stderr',''),limit=policy(config)['max_output_bytes']))
        if row['state']=='error' and not independent:raise StepCommandError('Bước '+str(row['index'])+' trả lỗi; không gửi bước sau.')
    for n,row in enumerate(value['steps']):
        if row['state']=='pending':
            allowed_previous = ('completed', 'error') if independent else ('completed',)
            if not all(x['state'] in allowed_previous for x in value['steps'][:n]):
                if any(l.get('collect') for l in links if l['id']==row['link_id']):raise ValueError('Bước chạy sai thứ tự.')
                continue
            with LOCK:
                if read(value['id']).get('stop_requested_at'):return
                assert_artifacts_unchanged(value)
                if independent:
                    validate_links(value, api.call('operations/'+value['operation_id']+'/links'))
                a=api.call('agents/'+value['target']['paw'])
                if a.get('group')!=value['temporary_group'] or not a.get('trusted') or value['target']['ip'] not in a.get('host_ip_addrs',[]) or a.get('host','').lower()!=value['target']['host'].lower() or not -60<=age(a['last_seen'])<=policy(config)['agent_max_age_seconds']:
                    raise ValueError('Agent/group/heartbeat thay đổi trước dispatch.')
                requirement=value['preflight']['steps'][n]
                if requirement['executor']['platform']!=a.get('platform') or requirement['executor']['name'] not in a.get('executors',[]):raise ValueError('Executor thay đổi trước dispatch.')
                if str(requirement.get('required_privilege') or '').lower() in ('elevated','admin','administrator','root','system') and str(a.get('privilege','')).lower() not in ('elevated','root','system'):raise ValueError('Privilege thay đổi trước dispatch.')
                api.call('operations/'+value['operation_id']+'/links/'+row['link_id'],'PATCH',{'status':-3})
                row['state']='sent'
            break


def run(identifier,config):
    value=read(identifier);api=api_for(config);held=False;operation_may_exist=False;receiver=None
    try:
        with InstanceLock(endpoint_activity_path(value['target']['ip'])), InstanceLock(endpoint_runner_path(value['target']['ip'])):
            held=True
            if read(identifier).get('stop_requested_at'):value.update(state='stopped');write(value);return
            ctx=context_for(value['scenario_job_id'],config)
            if value.get('execution_policy_override') is not None:
                if type(value['execution_policy_override']) is not bool:raise ValueError('Invalid execution policy')
                ctx=copy.deepcopy(ctx)
                ctx['plan']['metadata']['execution_mode']='independent_steps' if value['execution_policy_override'] else 'fail_fast'
            fresh=preflight(value['scenario_job_id'],config,api,ctx,exclude=identifier)
            api.deadline=None
            if not fresh['ready'] or fresh['binding_sha256']!=value['preflight']['binding_sha256'] or continue_after_step_error(value) != (fresh.get('independent_steps') is True) or age(value['created_at'])>fresh['policy']['preview_ttl_seconds']:
                value.update(state='blocked',error='Preflight/hash/target đã đổi hoặc preview hết hạn; xem kiểm tra mới.',preflight=fresh);write(value);return
            if fresh.get('fixed_case')=='EP-03':
                try:
                    from .demo_receiver import DemoReceiver
                    receiver=DemoReceiver(config,folder(identifier));receiver.start()
                except (OSError,ValueError) as error:
                    value.update(state='failed',error='Không khởi động được demo receiver: '+redact(str(error)));write(value);return
            from .execution_contracts import verify_expected, expected
            contract_path=folder(identifier)/'execution_expected.json'
            if contract_path.exists():
                contract=bridge.read(contract_path)
                verify_expected(contract,value)
                if contract!=expected(value):raise ValueError('Expected contract differs from validated source')
            agent=api.call('agents/'+value['target']['paw'])
            value.update(state='registering',original_group=agent['group'],temporary_group='scenario-'+identifier,
                         operation_name='Scenario execution '+identifier,mapping=[])
            write(value)
            api.deadline=time.monotonic()+90
            # Always new per-step IDs: no overwrite of shared abilities; repeated
            # source IDs remain separate steps under atomic planner semantics.
            private=[]
            for item in ctx['steps']:
                source=item['record']['ability'];ex=item['executor'];exec_id=str(uuid.uuid4())
                raw_command=str(ex.get('command') or '')
                raw_command=apply_bindings(raw_command,item['step'].get('parameters') or {},config,value['target']['ip'],origins_from_profile(ctx['profile']))
                ex=dict(ex,command=raw_command)
                command=execution_command(ex)
                private.append({'ability_id':exec_id,'name':'Scenario '+identifier+' step '+str(item['step']['step_index']),
                    'description':'Verified source '+item['record']['canonical_id'],'tactic':source.get('tactic') or 'execution',
                    'technique_id':source.get('technique_id') or 'T1059','technique_name':source.get('technique_name') or 'Command execution',
                    'privilege':source.get('privilege'),'repeatable':False,'requirements':[],'delete_payload':False,
                    'executors':[{'name':ex['name'],'platform':ex['platform'],'command':command,'timeout':min(120,int(ex.get('timeout') or 60)),
                                  'parsers':[],'payloads':[],'uploads':[],'cleanup':[]}]})
                value['mapping'].append({'index':item['step']['step_index'],'source_ability_id':item['record']['canonical_id'],
                    'source':item['record']['provenance'],'execution_ability_id':exec_id,'command_sha256':hashlib.sha256(command.encode()).hexdigest()})
            adv_id=str(uuid.uuid4());source_id=str(uuid.uuid4())
            manifest={'schema_version':VERSION,'execution_id':identifier,'plan_sha256':value['plan_sha256'],'survey':fresh['survey'],
                'artifacts':fresh['artifacts'],'mapping':value['mapping'],'adversary_id':adv_id,'source_id':source_id,'target':value['target'],
                'planner':fresh['planner'],'cleanup':'none_supported','transport':'psh_utf16le_encodedcommand_other_single_line_literal'}
            save(folder(identifier)/'execution_manifest.json',clean(manifest));write(value)
            for ability in private:
                api.call('abilities','POST',ability)
                actual=api.call('abilities/'+ability['ability_id'])
                if actual['executors'][0]['command']!=ability['executors'][0]['command']:raise ValueError('Registration command mismatch.')
            adv={'adversary_id':adv_id,'name':value['operation_name'],'description':'Explicit confirmed scenario '+identifier,
                 'atomic_ordering':[a['ability_id'] for a in private]}
            api.call('adversaries','POST',adv)
            api.call('sources','POST',{'id':source_id,'name':value['operation_name'],'facts':[],'rules':[],'relationships':[]})
            if read(identifier).get('stop_requested_at'):value.update(state='stopped');write(value);return
            # Journal before any group mutation, including uncertain PATCH responses.
            value['group_change_intent']=True;write(value)
            api.call('agents/'+value['target']['paw'],'PATCH',{'group':value['temporary_group']})
            members=api.call('agents?include=paw&include=group')
            if {a['paw'] for a in members if a.get('group')==value['temporary_group']}!={value['target']['paw']}:raise ValueError('Private group membership mismatch.')
            request={'name':value['operation_name'],'group':value['temporary_group'],'adversary':{'adversary_id':adv_id},
                'planner':{'id':fresh['planner']['id']},'source':{'id':source_id},'state':'paused','autonomous':0,'auto_close':True,
                'obfuscator':'plain-text','jitter':'2/4','use_learning_parsers':False}
            value.update(state='creating_operation',operation_post_intent=now());write(value)
            operation_may_exist=True
            try:
                op=api.call('operations','POST',request)
                value['operation_id']=op['id'];write(value)
            except Exception:
                locate_operation(api,value)
                # A lost response never grants permission to dispatch automatically.
                raise ValueError('Đã reconcile operation sau POST không chắc chắn; cần người dùng đối soát, không tự dispatch.')
            op=get_execution_operation(api,value);ensure_members(value,op)
            if op.get('adversary',{}).get('atomic_ordering')!=adv['atomic_ordering']:raise ValueError('Operation ordering mismatch.')
            api.deadline=None
            if read(identifier).get('stop_requested_at'):value['stop_requested_at']=read(identifier)['stop_requested_at']
            else:api.call('operations/'+value['operation_id'],'PATCH',{'state':'running'})
            value.update(state='running',operation_url=config['caldera_url'].rstrip('/')+'/#operations')
            write(value)
            deadline=time.monotonic()+policy(config)['timeout_seconds'];backoff=1
            while time.monotonic()<deadline:
                persisted=read(identifier)
                if persisted.get('stop_requested_at'):value['stop_requested_at']=persisted['stop_requested_at']
                op=get_execution_operation(api,value);ensure_members(value,op)
                links=api.call('operations/'+value['operation_id']+'/links')
                if value.get('stop_requested_at'):
                    links=_stop_operation(api,value)
                    if not any(l.get('collect') and not l.get('finish') for l in links):
                        if not operation_terminal(api,op):api.call('operations/'+op['id'],'PATCH',{'state':'finished'})
                        value.update(state='stopped',command_status='stopped');break
                    value['state']='stop_requested'
                else:
                    collect_results(api,value,links,config)
                    if operation_terminal(api,op):
                        if all(s['state']=='completed' for s in value['steps']):value.update(state='completed',command_status='success')
                        else:
                            for s in value['steps']:
                                if s['state'] not in ('completed','error'):s['state']='skipped'
                            value.update(state='failed',command_status='incomplete',error='Operation kết thúc nhưng có bước lỗi hoặc thiếu bước.')
                        break
                save(folder(identifier)/'operation-summary.json',{'schema_version':VERSION,'id':op['id'],'state':op['state'],
                    'paw':value['target']['paw'],'steps':clean(value['steps']),'checked_at':now()})
                write(value);time.sleep(backoff);backoff=min(5,backoff+1)
            else:raise TimeoutError('Hết thời gian theo dõi; cần dừng/đối soát lệnh đã dispatch.')
            # Release the receiver port BEFORE the terminal state is written so
            # a follow-up preview never races an in-flight listener shutdown.
            if receiver is not None:
                try:
                    receipts=receiver.stop()
                    save(folder(identifier)/'receiver_receipts.json',receipts)
                    value['receiver_receipts']=receipts
                except Exception:pass
                receiver=None
            value.update(finished_at=now(),execution_ended_at=max((s['finished_at'] for s in value['steps'] if s.get('finished_at')),default=now()))
            restore_group(api,value)
            save(folder(identifier)/'operation-summary.json',{'schema_version':VERSION,'id':op['id'],'operation_state':op['state'],'execution_state':value['state'],'command_status':value['command_status'],'steps':clean(value['steps']),'checked_at':now()})
            write(value)
    except StepCommandError as error:
        api.deadline=None
        try:
            links=_stop_operation(api,value);validate_links(value,links)
            if any(l.get('collect') and not l.get('finish') for l in links):
                raise ValueError('A dispatched command still has no finish evidence')
            op=get_execution_operation(api,value);ensure_members(value,op)
            if not operation_terminal(api,op):api.call('operations/'+op['id'],'PATCH',{'state':'finished'})
            op=get_execution_operation(api,value)
            if not operation_terminal(api,op):raise ValueError('Operation closure not confirmed')
            for step in value['steps']:
                if step['state'] not in ('completed','error'):step['state']='skipped'
            restore_group(api,value)
            value.update(state='failed',command_status='incomplete',error=str(error),finished_at=now(),
                         execution_ended_at=max((l['finish'] for l in links if l.get('finish')),default=now()))
        except Exception as close_error:
            value.update(state='recovery_required',error=redact(str(close_error)))
        write(value)
    except Exception as error:
        api.deadline=None
        value.update(state='recovery_required' if operation_may_exist or value.get('operation_id') else 'failed',error=redact(str(error)))
        if value.get('operation_id'):
            try:_stop_operation(api,value)
            except Exception:pass
        if not operation_may_exist and held:
            try:restore_group(api,value)
            except Exception as e:value.update(state='recovery_required',error=redact(str(e)))
        write(value)
    finally:
        if receiver is not None:
            try:
                receipts=receiver.stop()
                existing=read(identifier).get('receiver_receipts')
                if not existing:
                    save(folder(identifier)/'receiver_receipts.json',receipts)
                    value['receiver_receipts']=receipts
                    write(value)
            except Exception:
                pass
        with LOCK:THREADS.pop(identifier,None)
