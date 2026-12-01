import unittest
from engine.behavior_tracking import summarize


class MappingTests(unittest.TestCase):
    def fixture(self):
        ids=['lab-dir-create-000000000004','ransom-rename-note-000000000007','scoped-cleanup-000000000003']
        return {'collection':{'mode':'alerts_only','identity_policy':{'verified':True}},
                'steps':[{'index':i,'name':a} for i,a in enumerate(ids,1)],
                'expected_reality':{'steps':[{'index':i,'command_success':True,'expected':{'ability_id':a}} for i,a in enumerate(ids,1)]},
                'evidence':[{'index':'wazuh-alerts-1','document_id':str(i),'rule':{'id':'42'},'correlation':{'step_index':i,'ambiguous':False,'method':'explicit_execution_id'}} for i in range(1,4)]}

    def test_support_excluded_and_unique_rules_not_summed(self):
        r=self.fixture();r['evidence'].append(r['evidence'][1]);v=summarize(r)
        self.assertEqual(v['mapping']['test_steps'],1)
        self.assertEqual(v['mapping']['support_steps'],2)
        self.assertEqual(v['mapping']['unique_linked_alerts'],3)
        self.assertEqual(v['mapping']['unique_triggered_rules'],1)
        self.assertEqual(v['mapping']['test_unique_alerts'],1)
        self.assertEqual(v['mapping']['observation_percent'],100)
        self.assertIsNone(v['mapping']['detection_percent'])
        self.assertIsNone(v['rows'][1]['archive_documents'])

    def test_unknown_ids_not_guessed_from_names(self):
        r=self.fixture();r['expected_reality']['steps'][1]['expected']['ability_id']='unknown'
        v=summarize(r)['mapping'];self.assertEqual(v['unclassified_steps'],1)
        self.assertIsNone(v['observation_percent'])

    def test_failed_test_not_in_completed_denominator(self):
        r=self.fixture();r['expected_reality']['steps'][1]['command_success']=False
        v=summarize(r)['mapping'];self.assertEqual(v['completed_test_steps'],0)
        self.assertIsNone(v['alert_association_percent'])

    def test_untrusted_evidence_never_counts_as_observation(self):
        r=self.fixture();r['collection']['identity_policy']['verified']=False
        v=summarize(r)['mapping'];self.assertEqual(v['unique_linked_alerts'],0)
        self.assertEqual(v['observed_test_steps'],0)
