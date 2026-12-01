import unittest
from unittest.mock import patch,Mock
from engine import scenario_execution as e


class SessionFlowTests(unittest.TestCase):
    def test_profile_72h_preserves_fresh_agent_limit(self):
        p=e.policy({})
        self.assertEqual(p['survey_max_age_seconds'],259200)
        self.assertEqual(p['agent_max_age_seconds'],180)
        self.assertEqual(e.policy({'scenario_execution':{'survey_max_age_seconds':999999}})['survey_max_age_seconds'],259200)

    def check(self,state='finished',link=None,worker=False,wrong=False):
        row={'id':'a'*32,'state':'recovery_required','operation_id':'op','target':{'ip':'192.168.1.150'}}
        api=Mock();api.call.return_value=[link or {'finish':'done','status':0}]
        with patch.object(e,'pending',return_value=[row]),patch.object(e,'api_for',return_value=api),patch.object(e,'get_execution_operation',return_value={'state':state,'id':'op'}),patch.object(e,'ensure_members',side_effect=ValueError('identity') if wrong else None),patch.object(e,'validate_links'),patch.object(e,'reconcile') as recover,patch.dict(e.THREADS,{row['id']:Mock(is_alive=lambda:True)} if worker else {},clear=True):
            e.reconcile_finished_sessions('192.168.1.150',{})
            return recover.call_count,api

    def test_terminal_operation_can_reconcile(self):
        calls,api=self.check();self.assertEqual(calls,1)
        self.assertTrue(all(len(c.args)==1 for c in api.call.call_args_list))

    def test_active_worker_operation_link_or_wrong_identity_retains_lock(self):
        for kw in ({'worker':True},{'state':'running'},{'link':{'collect':'now','finish':None,'status':-3}},{'wrong':True}):
            self.assertEqual(self.check(**kw)[0],0)

    def test_pending_not_dispatched_link_retains_lock(self):
        self.assertEqual(self.check(link={'collect':None,'finish':None,'status':-1})[0],0)
