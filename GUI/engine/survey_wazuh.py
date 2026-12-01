"""Read-only Survey adapter for the same connector used by execution reports."""
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from .wazuh_connector import Connector, ConnectorError


def observe(root, request, agent, endpoint, connector_factory=Connector):
    path=Path(root)/'telemetry_report.json'
    if not path.is_file() or path.is_symlink():return {'status':'not_configured','samples':[]}
    settings=json.loads(path.read_text(encoding='utf-8'))
    if settings.get('enabled') is not True:return {'status':'not_configured','samples':[]}
    settings.update(max_pages=3,max_events=500,timeout_seconds=10,max_collection_seconds=25)
    client=connector_factory(settings)
    identity=client.identity({'ip':request['target_ip']})
    if identity.get('ip')!=request['target_ip'] or not identity.get('id'):
        raise ConnectorError('survey_identity_mismatch')
    now=datetime.now(timezone.utc)
    window={'start':(now-timedelta(hours=24)).isoformat(),'end':now.isoformat()}
    result=client.collect(identity,window)
    expected_path=(endpoint or {}).get('data',{}).get('telemetry_observations',{}).get('web_access_logs',{}).get('path')
    samples=[];seen=set()
    for hit in result.get('hits',[]):
        source=hit.get('_source',{});observed=source.get('agent') or {}
        if any(observed.get(k)!=identity.get(k) for k in ('id','ip','name')):continue
        try:
            value=(source.get('timestamp') or source.get('@timestamp','')).replace('Z','+00:00')
            value=re.sub(r'([+-]\d{2})(\d{2})$',r'\1:\2',value)
            stamp=datetime.fromisoformat(value)
            if not now-timedelta(hours=24)<=stamp<=now+timedelta(seconds=120):continue
        except (ValueError,TypeError):continue
        data=source.get('data') or {}
        if (data.get('soc') or {}).get('component') in ('execution','survey','scenario'):continue
        fields=['wazuh_ingestion'];system=(data.get('win') or {}).get('system') or {}
        host=str(system.get('computer','')).split('.')[0].casefold()
        if host==agent['host'].split('.')[0].casefold() and 'endpoint' in request['survey_scope']:
            event=str(system.get('eventID',''));channel=system.get('channel')
            if (channel=='Microsoft-Windows-Sysmon/Operational' and event=='1') or (channel=='Security' and event=='4688'):fields.append('process_events')
            if channel=='Microsoft-Windows-Sysmon/Operational' and event=='3':fields.append('network_events')
        location=str(source.get('location','')).replace('\\','/').casefold()
        if expected_path and 'web' in request['survey_scope'] and location==expected_path.replace('\\','/').casefold():fields.append('web_access_logs')
        for field in fields:
            if field in seen:continue
            if not hit.get('_id') or not hit.get('_index'):continue
            seen.add(field);samples.append({'field':field,'source':'wazuh_indexer','document_id':hit['_id'],
                'index':hit['_index'],'agent_id':identity['id'],'timestamp':stamp.isoformat()})
    return {'status':'checked','identity':identity,'samples':samples,'window':window,
            'mode':result.get('mode'),'truncated':result.get('truncated',False),
            'limitation':'A bounded 24-hour sample can prove presence, not absence or detection.'}
