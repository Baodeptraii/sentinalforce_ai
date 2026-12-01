import copy
import unittest
from engine.behavior_tracking import refine, summarize

G='11111111-2222-3333-4444-555555555555'
class TrackingTests(unittest.TestCase):
    def setUp(self):
        self.record={'target':{'ip':'192.0.2.1'},'steps':[{'index':1,'process_id':123,'collected_at':'2026-11-30T00:00:00Z','finished_at':'2026-11-30T00:00:30Z'}]}
        self.state={'identity_policy':{'verified':True},'identity':{'id':'009'}}
        self.anchor={'agent':{'id':'009','ip':'192.0.2.1'},'index':'wazuh-alerts-test','document_id':'a','source':{'event_id':'1'},'process':{'processId':'123','processGuid':G},'timestamp':'2026-11-30T00:00:01Z','correlation':{'ambiguous':False,'method':'process_id_and_dispatch_interval','step_index':1}}
        self.event=copy.deepcopy(self.anchor);self.event.update(document_id='b',timestamp='2026-11-30T00:00:10Z',source={'event_id':'3'},correlation={'ambiguous':True,'method':'host_time_candidate','step_index':None,'explicit_conflict':False})

    def test_same_guid_links_without_mutating_input(self):
        original=copy.deepcopy([self.anchor,self.event]);out=refine(original,self.record,self.state)
        self.assertEqual(out[1]['correlation']['method'],'same_process_guid')
        self.assertEqual(out[1]['correlation']['anchor']['document_id'],'a')
        self.assertTrue(original[1]['correlation']['ambiguous'])

    def test_host_time_pid_or_tag_alone_do_not_link(self):
        self.event['process']={'processId':'123'}
        self.assertTrue(refine([self.anchor,self.event],self.record,self.state)[1]['correlation']['ambiguous'])

    def test_legacy_missing_conflict_metadata_requires_recollection(self):
        del self.event['correlation']['explicit_conflict']
        self.assertTrue(refine([self.anchor,self.event],self.record,self.state)[1]['correlation']['ambiguous'])

    def test_wrong_identity_marker_time_conflict_and_overlap(self):
        for change in ['identity','marker','time','conflict','overlap','untrusted']:
            e=copy.deepcopy(self.event);r=copy.deepcopy(self.record);s=copy.deepcopy(self.state)
            if change=='identity':e['agent']['id']='010'
            if change=='marker':e['test_marker']=True
            if change=='time':e['timestamp']='2026-11-30T01:00:00Z'
            if change=='conflict':e['correlation']['explicit_conflict']=True
            if change=='overlap':r['_overlapping_execution']=True
            if change=='untrusted':s['identity_policy']['verified']=False
            self.assertTrue(refine([self.anchor,e],r,s)[1]['correlation']['ambiguous'],change)

    def test_guid_assigned_to_two_steps_does_not_choose_one(self):
        second=copy.deepcopy(self.anchor);second['document_id']='c';second['correlation']['step_index']=2
        self.record['steps'].append(dict(self.record['steps'][0],index=2))
        self.assertTrue(refine([self.anchor,second,self.event],self.record,self.state)[2]['correlation']['ambiguous'])

    def test_parent_pid_anchor_cannot_seed_child_guid(self):
        self.anchor['process']['processId']='456'
        self.assertTrue(refine([self.anchor,self.event],self.record,self.state)[1]['correlation']['ambiguous'])

    def test_child_guid_one_hop_and_no_inferred_anchor(self):
        self.event['process']={'processGuid':'aaaaaaaa-2222-3333-4444-555555555555','parentProcessGuid':G}
        child=copy.deepcopy(self.event);child['document_id']='c';child['process']={'parentProcessGuid':self.event['process']['processGuid']}
        out=refine([self.anchor,self.event,child],self.record,self.state)
        self.assertEqual(out[1]['correlation']['method'],'child_process_guid')
        self.assertTrue(out[2]['correlation']['ambiguous'])

    def test_counts_are_steps_not_alerts_and_detection_unknown(self):
        event=copy.deepcopy(self.anchor);event['rule']={'id':'42','mitre_ids':['T1057']}
        report={'collection':self.state,'evidence':[event,event], 'steps':[{'index':1,'name':'Discovery'}],
                'expected_reality':{'steps':[{'index':1,'command_success':True,'expected':{'technique_ids':['T1057']}}]}}
        value=summarize(report)
        self.assertEqual(value['counts']['alert_associated'],1)
        self.assertEqual(value['rows'][0]['linked_alerts'],1)
        self.assertIsNone(value['counts']['detected'])
        self.assertEqual(value['counts']['detection_unknown'],1)

    def test_fixture_detection_evaluation_is_opt_in_and_traceable(self):
        criteria = {'file-lifecycle-2': {'version': 'fixture_detection_criteria_v1',
                    'id': 'fixture-contract', 'rule_id': 'fixture-rule',
                    'channel': 'Fixture/Operational', 'event_id': 'fixture-event'}}
        archive = dict(self.anchor, index='wazuh-archives-fixture', document_id='archive',
                       source={'channel': 'Fixture/Operational', 'event_id': 'fixture-event'},
                       correlation=dict(self.anchor['correlation'], explicit_conflict=False))
        alert = dict(archive, index='wazuh-alerts-fixture', document_id='alert', rule={'id': 'fixture-rule'})
        report = {'collection': dict(self.state, fixture=True, status='complete', mode='alerts_and_archives',
                                     truncated=False, ingest_pending=False),
                  'fixture_criteria': criteria, 'evidence': [archive, alert, alert],
                  'expected_reality': {'steps': [
                      {'index': i, 'step_id': str(i), 'command_success': i == 1, 'command_status': status,
                       'expected': {'ability_id': ability}}
                      for i, (status, ability) in enumerate([
                          ('completed', 'file-lifecycle-2'), ('error', 'file-lifecycle-2'),
                          ('not_run', 'file-lifecycle-2'), ('error', 'file-lifecycle-1')], 1)]}}
        original = copy.deepcopy(report)
        value = summarize(report)
        self.assertEqual(value['evaluation']['distribution'],
                         {'detected': 0, 'no_detection_observed': 0, 'not_evaluable': 1})
        self.assertEqual(value['evaluation']['evaluated'], 0)
        self.assertEqual(value['rows'][0]['detection_status'], 'not_evaluable')
        self.assertIsNone(value['counts']['detected'])

        def evaluate():
            return summarize(report, fixture_criteria=criteria)['evaluation']

        result = evaluate()
        self.assertEqual((result['eligible'], result['evaluated'], result['excluded_failed'],
                          result['excluded_unrun']), (1, 1, 1, 1))
        self.assertEqual(result['distribution']['detected'], 1)
        self.assertEqual(result['rows'][0]['criterion']['id'], 'fixture-contract')
        self.assertEqual(result['rows'][0]['evidence'], [
            {'index': 'wazuh-alerts-fixture', 'document_id': 'alert', 'rule_id': 'fixture-rule'}])
        self.assertEqual(report, original)
        self.assertEqual(evaluate(), result)
        report['collection'].pop('fixture')
        self.assertEqual(evaluate()['distribution']['not_evaluable'], 1)
        report['collection']['fixture'] = True
        report['evidence'] = [archive, dict(alert, rule={'id': 'unrelated-rule', 'mitre_ids': ['T1057']})]
        result = evaluate()
        self.assertEqual(result['distribution']['no_detection_observed'], 1)
        self.assertEqual(result['rows'][0]['evidence'], [{'index': 'wazuh-archives-fixture', 'document_id': 'archive'}])
        self.assertEqual(set(result['improvements'][0]), {'title', 'impact', 'action', 'verify'})
        for key, bad in [('mode', 'alerts_only'), ('ingest_pending', True), ('truncated', True),
                         ('identity_policy', {'verified': False}), ('error', 'query_failed')]:
            with self.subTest(key=key):
                report['collection'] = dict(original['collection'], **{key: bad})
                self.assertEqual(evaluate()['distribution']['not_evaluable'], 1)
        report['collection'] = original['collection']
        report['evidence'] = [archive, dict(alert, correlation=dict(alert['correlation'], ambiguous=True))]
        result = evaluate()
        self.assertEqual(result['distribution']['not_evaluable'], 1)
        self.assertEqual(result['rows'][0]['reason'], 'unresolved_fixture_alert')
        self.assertEqual(result['rows'][0]['evidence'][0]['document_id'], 'alert')
        for evidence in ([], [dict(alert, source={'channel': 'Wrong source', 'event_id': 'fixture-event'})],
                         [dict(archive, correlation=dict(archive['correlation'], explicit_conflict=True))]):
            report['evidence'] = evidence
            self.assertEqual(evaluate()['distribution']['not_evaluable'], 1)

    def test_powershell_emitter_requires_create_anchor_and_matching_channel(self):
        self.event['process']={'systemProcessId':'123'}
        self.event['source']={'channel':'Microsoft-Windows-PowerShell/Operational','event_id':'4104'}
        out=refine([self.anchor,self.event],self.record,self.state)
        self.assertEqual(out[1]['correlation']['method'],'powershell_emitter_pid_with_process_create_anchor')
        self.event['source']['channel']='Security'
        self.assertTrue(refine([self.anchor,self.event],self.record,self.state)[1]['correlation']['ambiguous'])
