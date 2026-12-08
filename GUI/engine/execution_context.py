"""Read-only runtime helper. Run with Scenario Python; never calls an LLM or CALDERA."""
import hashlib
import copy
import json
import sys
from pathlib import Path
import re

REVIEWED_INVENTORY = {
    'f8de05d1741dcc468f772ab0ff4dac72': (
        'b1e6e8fbdfccdac5272e8448ce3a5c068fe7dcbe012dd01027371941b238bf4f', 'tasklist'),
    'a6bff7612c9f5dec9c44574181feac26': (
        'a663dffdf90c8d17b588ef389a01a24144b45191ff22eb78dc641f5e67c96139', 'powershell.exe Get-Service'),
    'dca8b042fcdffcc1f5cddcff4122c434': (
        '43dd478d4df62b1b346111f786dfdc6350031f30954541422bd860943d83e627',
        r'systeminfo && reg query HKLM\SYSTEM\CurrentControlSet\Services\Disk\Enum'),
}

# Reviewed fixed-demo sources: canonical_id -> (frozenset of cases, pinned
# catalog revision, pinned executor platform/name). A revision change here is
# a new review, never an automatic accept.
FIXED_SOURCES = {
    # EP-01 stock sources
    'f8de05d1741dcc468f772ab0ff4dac72': (frozenset(('EP-01',)),
        'b1e6e8fbdfccdac5272e8448ce3a5c068fe7dcbe012dd01027371941b238bf4f', ('windows', 'cmd')),
    'a6bff7612c9f5dec9c44574181feac26': (frozenset(('EP-01',)),
        'a663dffdf90c8d17b588ef389a01a24144b45191ff22eb78dc641f5e67c96139', ('windows', 'cmd')),
    'dca8b042fcdffcc1f5cddcff4122c434': (frozenset(('EP-01',)),
        '43dd478d4df62b1b346111f786dfdc6350031f30954541422bd860943d83e627', ('windows', 'cmd')),
    'feaced8f-f43f-452a-9500-a5219488abb8': (frozenset(('EP-01',)),
        'b8654bcc5d054e5312e5526a313fa4e1ac6848e1bd401495b158968ac079d12b', ('windows', 'psh')),
    '670f7a429a198da72915103c264bded4': (frozenset(('EP-01',)),
        'a40758abf82a827cd601f6daab9a920e8b4a43ae3b9c6ba4a3eec13241d31263', ('windows', 'cmd')),
    'e06fb51c7690053f4bee3efd998a621b': (frozenset(('EP-01',)),
        'a44820b1487dd893aadcd3492bdeb392186a8994c9790c384ad06c8de3cce737', ('windows', 'cmd')),
    # EP-02 split sources
    'lab-dir-create-000000000004': (frozenset(('EP-02',)),
        '2b61b4798a565770e507d805bf5fe9315ea2bfa72c6cd9284a4dc0634ce0a617', ('windows', 'psh')),
    'lab-files-hash-000000000005': (frozenset(('EP-02',)),
        'a0cca545832ea1e4ae4ee839466dc31dc29378a4ded38715f3db121c039a1e70', ('windows', 'psh')),
    'ransom-append-000000000006': (frozenset(('EP-02',)),
        '801415e7c46e6cef232ebc99bbb43d457ebeab8a513dc7b58a95d9bf1e58cbee', ('windows', 'psh')),
    'ransom-rename-note-000000000007': (frozenset(('EP-02',)),
        'dc490fbb8cadf93d965063fb00b91113895f096922684c0e08ed8b48f0451341', ('windows', 'psh')),
    'scoped-cleanup-000000000003': (frozenset(('EP-02',)),
        '56d84b9d0afc0b0360f520bb836e4ada3f7161808eb79d48e507dd5d143af186', ('windows', 'psh')),
    # WEB session split sources (WEB-01 + WEB-02)
    'dvwa-login-page-000000000008': (frozenset(('WEB-01', 'WEB-02')),
        '9bcdaec382fda790e97c53a056dd7b193363a7549597ffa442a4b1582a759e8c', ('windows', 'psh')),
    'dvwa-login-post-000000000009': (frozenset(('WEB-01', 'WEB-02')),
        '38762eb3f98ff33621c934b30020de7e960606ee71e5a5ab483e5f388558b72a', ('windows', 'psh')),
    'dvwa-security-low-000000000010': (frozenset(('WEB-01', 'WEB-02')),
        '212680927154f33fb8e23b5fdbe034cfe821b9a71fc290b2416f25446ccebf60', ('windows', 'psh')),
    # WEB-01 split sources
    'sqli-baseline-000000000011': (frozenset(('WEB-01',)),
        '1bf5470a1f041d3821bc5e5ceef5e4b41081b0dd923980dbcc951ab4024a1408', ('windows', 'psh')),
    'sqli-union-probe-000000000012': (frozenset(('WEB-01',)),
        '111d5c6c27d29fcf2b95dd27a676f536b04ed5b1e0dbdc47cfd48dbf6f398cce', ('windows', 'psh')),
    'xss-reflection-000000000013': (frozenset(('WEB-01',)),
        'e1297dfc200c7c31f507f414f17e0b7d4b117a3d452b2ce3e6d398bfa1943036', ('windows', 'psh')),
    'xss-browser-exec-000000000014': (frozenset(('WEB-01',)),
        '879d9336a48b91f55fde648b84ac9f2ec9b61549a057870e6ed1ab4697ef6599', ('windows', 'psh')),
    # WEB-02 split sources
    'brute-wrong-attempts-000000000015': (frozenset(('WEB-02',)),
        '1ac45d9355be6ac5be35524bb81cf2fe7da1b2763d4574f6dc3c4d9f25dfafab', ('windows', 'psh')),
    'brute-final-attempt-000000000016': (frozenset(('WEB-02',)),
        '9c68e194aa88c4c420aac309870bc1f2707f9764de70cfb2170049faf067d3c4', ('windows', 'psh')),
    # EP-03 split sources
    'http-beacon-seq1-000000000017': (frozenset(('EP-03',)),
        '4ccf64ca8caa9383f0c0b2154fc3287cb5f0ca8e19fb6fa96b150fc892c5ceac', ('windows', 'psh')),
    'http-beacon-seq2-000000000018': (frozenset(('EP-03',)),
        'dc0b7c53909400402eb7091f7da69d478f1d9cb2a3ea4ba23c4245de64050775', ('windows', 'psh')),
    'http-beacon-seq3-000000000019': (frozenset(('EP-03',)),
        '9bb2437f823c93ffd846065f970a72eb47617b05d2b8aedef839779b1156a92b', ('windows', 'psh')),
    'http-beacon-seq4-000000000020': (frozenset(('EP-03',)),
        '6b5ae257349f8ec1d9844537b8fa77ebe665b846d2a0a3557dbbdfc8de557908', ('windows', 'psh')),
    'http-beacon-seq5-000000000021': (frozenset(('EP-03',)),
        '9ed42b95a938aeec9837d40e10ffb115ce49f5ca93051df405295af758b387e2', ('windows', 'psh')),
    'exfil-prep-000000000022': (frozenset(('EP-03',)),
        'a949fd3b08770fe1affa52c469a41f411eb94bcbb5328063a33dbdd1f0263762', ('windows', 'psh')),
    'exfil-send-000000000023': (frozenset(('EP-03',)),
        '20db68db96a287f8f6601dc748793887f7c49f175f48ecedf38e1b13f9b4c715', ('windows', 'psh')),
}


def is_reviewed_fixed(record, executor):
    """Match a fixed-demo source against the pinned revision and executor."""
    if not record or not executor:
        return False
    expected = FIXED_SOURCES.get(record['canonical_id'])
    return (
        expected is not None
        and (executor['platform'], executor['name']) == expected[2]
        and record['provenance']['revision'] == expected[1]
    )


def fixed_case_for_steps(steps):
    """The single fixed case shared by all steps, or None (mixed/unpinned)."""
    inventory_ids=list(REVIEWED_INVENTORY)
    if (len(steps)==len(inventory_ids)
        and [item.get('record',{}).get('canonical_id') for item in steps]==inventory_ids
        and all(is_reviewed_inventory(item.get('record'),item.get('executor')) for item in steps)):
        return 'EP-01'
    import functools
    sets = []
    for item in steps:
        record, executor = item.get('record'), item.get('executor')
        if not record or not executor or not is_reviewed_fixed(record, executor):
            return None
        sets.append(FIXED_SOURCES[record['canonical_id']][0])
    common = functools.reduce(lambda a, b: a & b, sets) if sets else None
    if not common or len(common) != 1:
        return None
    return next(iter(common))


def is_reviewed_inventory(record, executor):
    if not record or not executor:
        return False
    expected = REVIEWED_INVENTORY.get(record['canonical_id'])
    return (
        expected is not None
        and (executor['platform'], executor['name']) == ('windows', 'cmd')
        and expected == (record['provenance']['revision'], executor.get('command'))
    )


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inspect(root, folder):
    import yaml
    sys.path.insert(0,str(root))
    from scenario_agent.models import validate_contract
    from scenario_agent.catalog import ability, connect
    from scenario_agent.config import Config
    from scenario_agent.survey_input import verify_snapshot
    from scenario_agent.target_evidence import catalog_handles
    plan=yaml.safe_load((folder/'scenario_plan.yml').read_text())
    contract_plan=copy.deepcopy(plan)
    execution_mode=contract_plan.get('metadata',{}).pop('execution_mode',None)
    if execution_mode not in (None,'fail_fast','independent_steps'):
        raise ValueError('Invalid execution_mode')
    validate_contract(root,'plan',contract_plan)
    profile=json.loads((folder/'planning_target.json').read_text())
    policy=json.loads((folder/'policy.json').read_text())
    job=json.loads((folder/'job.json').read_text())
    problems=[];evidence={'verified':False,'detection':'unknown'}
    if plan['metadata']['target_id']!=profile['id'] or policy['target_id']!=profile['id'] or policy['target_ip']!=profile['address']:
        problems.append('Target của plan/profile/policy không trùng khớp.')
    if len(plan['atomic_ordering'])!=len(plan['metadata']['steps']) or plan['atomic_ordering']!=[s['ability_id'] for s in plan['metadata']['steps']]:
        problems.append('Thứ tự/ID bước không khớp atomic_ordering.')
    artifacts=[]
    for name in ('scenario_plan.yml','planning_target.json','policy.json','provenance.json','context_selection.json','compatibility_report.json','step_evidence.json','validation_report.json'):
        p=folder/name
        if p.is_file():
            if p.is_symlink(): raise ValueError('Artifact symlink refused')
            artifacts.append({'file':name,'sha256':digest(p)})
    if (folder/'input/input_manifest.json').exists():
        envelope,target=verify_snapshot(folder/'input',job.get('input_manifest_sha256'))
        if target['id']!=profile['id'] or target['address']!=profile['address'] or envelope['policy']!=policy:
            problems.append('Input snapshot khác target/policy.')
        top=copy.deepcopy(profile);pinned=copy.deepcopy(target)
        top.get('capabilities',{}).pop('execution_scope',None);pinned.get('capabilities',{}).pop('execution_scope',None)
        if top!=pinned:problems.append('Planning profile khác snapshot đã ghim.')
        profile=target
        evidence={'verified':True,'survey_run_id':envelope['survey']['survey_run_id'] if 'survey' in envelope and 'survey_run_id' in envelope['survey'] else None,
                  'detection':'unknown'}
        context=json.loads((folder/'input/survey/survey_context.json').read_text())
        evidence.update(survey_run_id=context['survey_run_id'],finished_at=context['finished_at'],scope=context['scope'])
        artifacts.append({'file':'input/input_manifest.json','sha256':digest(folder/'input/input_manifest.json')})
        for name in ('context_selection.json','compatibility_report.json','step_evidence.json'):
            if not (folder/name).is_file():problems.append('Thiếu artifact context: '+name)
    else: problems.append('Plan profile_only: thiếu snapshot Survey v2 đã ghim; tạo phiên bản mới từ Survey.')
    config=Config(root)
    result=json.loads((folder/'result.json').read_text())
    states=[p for p in (folder/'runs').glob('*/state.json') if not p.is_symlink()]
    state=next((json.loads(p.read_text()) for p in states if json.loads(p.read_text()).get('run_id')==result.get('run_id')),None)
    if not state:problems.append('Thiếu checkpoint nguồn của plan.')
    else:
        from scenario_agent.workflow import Workflow
        config.runs=folder/'runs'
        try: Workflow(config).check_fingerprints(state)
        except (ValueError,OSError,KeyError): problems.append('Checkpoint/input/code fingerprint đã đổi; cần phiên bản mới hoặc revalidation.')
        for name,key in [('context_selection.json','context_selection'),('compatibility_report.json','compatibility_report'),('step_evidence.json','validation_report'),('validation_report.json','validation_report')]:
            if evidence['verified'] and (not (folder/name).is_file() or json.loads((folder/name).read_text())!=state.get(key)):
                problems.append('Artifact khác checkpoint: '+name)
        if state.get('plan')!=plan:problems.append('Plan khác checkpoint đã kiểm tra; cần revalidation.')
        if state.get('catalog_sha256')!=digest(config.catalog):problems.append('Catalog đã thay đổi từ khi sinh plan.')
    rows=[]
    with connect(config.catalog) as db:
        for step in plan['metadata']['steps']:
            issues=[];record=None;executor=None
            try:
                record=ability(db,step['ability_id'])
                provenance=record['provenance']
                source_path=root/record['source']['original_path']
                path=source_path.resolve()
                if root.resolve() not in path.parents or any(p.is_symlink() for p in (source_path,*source_path.parents)) or not path.is_file() or digest(path)!=provenance['revision']:
                    issues.append('File nguồn ability thiếu hoặc hash sai.')
                if (step['executor'].get('privilege') or None)!=(record['ability'].get('privilege') or None):issues.append('Privilege khai báo khác nguồn catalog.')
                matches=[ex for ex in record['ability']['executors'] if ex['name']==step['executor']['name'] and ex['platform']==step['executor']['platform']]
                if len(matches)!=1:issues.append('Executor nguồn thiếu/không duy nhất.')
                else:executor=matches[0]
                accepted = [provenance]
                if executor:
                    # Hai dang location (path tho va catalog:// handle) tro cung ban ghi hien hanh;
                    # so sanh gom revision nen drift revision van bi chan binh thuong.
                    published = catalog_handles({'abilities':[{'record':record}]})
                    accepted.append(published['abilities'][0]['record']['provenance'])
                if not all(any(source in refs for source in accepted)
                           for refs in (step['sources'], plan['metadata']['selection']['sources'])):
                    issues.append('Revision/provenance không trùng catalog.')
            except (LookupError,ValueError,OSError,KeyError) as error:
                issues.append('Không resolve được ability nguồn: '+type(error).__name__)
            rows.append({'step':step,'record':record,'executor':executor,'blockers':issues})
    return {'plan':plan,'profile':profile,'policy':policy,'evidence':evidence,'artifacts':artifacts,'steps':rows,'blockers':problems}


def is_inventory_command(command):
    """Recognize standalone local inventory commands without arguments."""
    return isinstance(command, str) and re.fullmatch(
        r'(?:tasklist(?:\.exe)?|Get-Process|Get-Service|hostname|systeminfo|ipconfig)',
        command.strip(), re.IGNORECASE,
    ) is not None


if __name__=='__main__':
    try:
        result=inspect(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
        print(json.dumps(result,ensure_ascii=False))
    except Exception as error:
        print(json.dumps({'context_error':type(error).__name__},ensure_ascii=False))
        sys.exit(1)
