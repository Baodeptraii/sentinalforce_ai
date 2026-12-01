import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from engine import report_insights as insights
from engine.flow_source import excerpt, SOURCES
from engine.wazuh_connector import Connector, ConnectorError


class InsightsTests(unittest.TestCase):
    def setUp(self):
        self.event = {'index':'wazuh-alerts-lab','document_id':'one','rule':{'id':'42','description':'Process created','mitre_ids':['T1059.001']},
                      'correlation':{'ambiguous':False,'step_index':1},'test_marker':False}
        self.report = {'collection':{'identity_policy':{'verified':True}},'evidence':[self.event,self.event],
            'expected_reality':{'steps':[{'index':1,'command_success':True,'telemetry_matched':True,
                'expected':{'technique_ids':['T1057'],'alert':{'rule_ids':[]}}}]}}

    def test_alerts_are_deduplicated_and_tags_do_not_prove_detection(self):
        before = copy.deepcopy(self.report)
        r = insights.build(self.report, {'status':'complete','rules':[{'id':'42','status':'enabled','mitre_ids':['T1059.001']}]})
        self.assertEqual(r['rules'][0]['count'],1)
        self.assertEqual(r['rules'][0]['linked'],1)
        self.assertEqual(r['steps'][0]['matching_tags'],[])
        self.assertIn('Chưa đủ',r['steps'][0]['conclusion'])
        self.assertEqual(self.report,before)

    def test_unverified_identity_and_marker_never_count_as_linked(self):
        self.report['collection']['identity_policy']['verified']=False
        self.assertEqual(insights.build(self.report,{})['rules'][0]['linked'],0)
        self.report['collection']['identity_policy']['verified']=True
        self.event['test_marker']=True
        result=insights.build(self.report,{})
        self.assertEqual(result['rules'][0]['linked'],0)
        self.assertEqual(result['steps'][0]['observed_rule_ids'],[])

    def test_partial_inventory_never_claims_no_matching_rule(self):
        r=insights.build(self.report,{'status':'partial','rules':[]})
        self.assertEqual(r['rules'][0]['current_status'],'unknown')
        self.assertTrue(any('chưa đầy đủ' in a for a in r['steps'][0]['actions']))

    def test_disabled_matching_rule_is_not_enabled_candidate(self):
        r=insights.build(self.report,{'status':'complete','rules':[{'id':'42','status':'disabled','mitre_ids':['T1057']}]})
        self.assertEqual(r['steps'][0]['candidate_count'],1)
        self.assertEqual(r['steps'][0]['enabled_candidates'],[])

    def test_inventory_reads_all_pages_and_caches(self):
        client=Mock()
        rows=[{'id':i,'status':'enabled','mitre':['T1057']} for i in range(500)]
        client.request.side_effect=['jwt',{'data':{'affected_items':rows,'total_affected_items':501}},
                                    {'data':{'affected_items':[{'id':500,'status':'disabled'}],'total_affected_items':501}}]
        with tempfile.TemporaryDirectory() as folder, patch('engine.wazuh_connector.Connector',return_value=client):
            result=insights.refresh_inventory(Path(folder),{})
            self.assertEqual(result['status'],'complete')
            self.assertEqual(len(result['rules']),501)
            self.assertEqual(insights.refresh_inventory(Path(folder),{}),result)
            self.assertEqual(client.request.call_count,3)

    def test_inventory_permission_denied_stays_unknown(self):
        client=Mock();client.request.side_effect=ConnectorError('http_403',403)
        with tempfile.TemporaryDirectory() as folder, patch('engine.wazuh_connector.Connector',return_value=client):
            result=insights.refresh_inventory(Path(folder),{})
            self.assertEqual(result['status'],'unavailable')
            self.assertEqual(result['rules'],[])

    def test_source_allowlist_rejects_paths_and_limits_excerpt(self):
        for key in SOURCES:
            item=excerpt(key)
            self.assertLessEqual(len(item['code'].splitlines()),80)
            self.assertTrue(item['sha256'])
        with self.assertRaises(ValueError):excerpt('../../config.json')
        with self.assertRaises(ValueError):excerpt('llm_key')

    def test_rules_endpoint_cannot_write_or_escape_query(self):
        c=Connector.__new__(Connector)
        for path,body in [('/rules?offset=0&limit=500&sort=id',{}),('/rules/files/x',None),('/rules?offset=0&limit=500&sort=id&x=1',None)]:
            with self.assertRaises(ConnectorError) as error:c.request('api',path,body)
            self.assertEqual(error.exception.code,'read_endpoint_refused')
