import tempfile,unittest,json
from pathlib import Path
from unittest.mock import Mock,patch
from datetime import datetime,timezone
from engine.fixed_case_registry import classify_case
from engine import survey_wazuh


class DemoReadinessTests(unittest.TestCase):
    def test_ransomware_alias(self):
        self.assertEqual('EP-02',classify_case('kiểm tra khả năng phát hiện mã độc ransomware')['case_id'])

    def test_mixed_or_negated_intent_not_forced(self):
        for text in ['không chạy ransomware','do not run ransomware']:
            self.assertIsNone(classify_case(text))
        # A distinctive intent keyword plus a generic discovery mention maps to
        # the strong-signal case; two DIFFERENT strong signals stay ambiguous.
        self.assertEqual('EP-02',classify_case('ransomware và discovery')['case_id'])
        self.assertIsNone(classify_case('dvwa brute force và sql injection cùng lúc'))

    def test_shared_wazuh_identity_and_scope(self):
        with tempfile.TemporaryDirectory() as temp:
            Path(temp,'telemetry_report.json').write_text(json.dumps({'enabled':True}))
            client=Mock();identity={'id':'009','name':'registered_alias','ip':'192.0.2.1'}
            client.identity.return_value=identity
            def hit(ident):return {'_id':ident['id'],'_index':'wazuh-alerts-test','_source':{
                'timestamp':datetime.now(timezone.utc).isoformat(),'agent':ident,
                'data':{'win':{'system':{'computer':'PTIT','channel':'Microsoft-Windows-Sysmon/Operational','eventID':'3'}}}}}
            client.collect.return_value={'hits':[hit(dict(identity,id='wrong')),hit(identity)],'mode':'alerts_only','truncated':True}
            result=survey_wazuh.observe(temp,{'target_ip':'192.0.2.1','survey_scope':['endpoint']},{'host':'PTIT'},{},lambda _:client)
            self.assertEqual({'network_events','wazuh_ingestion'},{s['field'] for s in result['samples']})
            self.assertTrue(all(s['agent_id']=='009' for s in result['samples']))
            result=survey_wazuh.observe(temp,{'target_ip':'192.0.2.1','survey_scope':['web']},{'host':'PTIT'},{},lambda _:client)
            self.assertEqual(['wazuh_ingestion'],[s['field'] for s in result['samples']])
