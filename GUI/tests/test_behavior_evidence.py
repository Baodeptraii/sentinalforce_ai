import copy,unittest
from engine.behavior_evidence import summarize
from engine.runtime_fixed_cases import CASE_CHAINS


def record(case,outputs):
    return {'preflight':{'steps':[{'source_ability_id':a} for a in CASE_CHAINS[case]],'policy':{'max_output_bytes':16384}},
            'steps':[{'index':i+1,'state':'completed','exit_code':0,'stdout':s,
                      'collected_at':'2026-11-26T00:00:00Z','finished_at':'2026-11-26T00:01:00Z'} for i,s in enumerate(outputs)]}


class BehaviorTests(unittest.TestCase):
    def test_exit_zero_or_marker_in_wrong_source_not_proof(self):
        r=record('WEB-02',['','WEB02_BRUTE_OK attempts=5 hard_bound=5'])
        self.assertEqual('unknown',summarize(r)['steps'][1]['status'])
        r['preflight']['steps']=[]
        self.assertIsNone(summarize(r)['case_id'])

    def test_bounded_attempts_and_no_mutation(self):
        r=record('WEB-02',['DVWA_SESSION_OK login_verified security=low',
            '\n'.join('ATTEMPT %d guessed_correctly=False'%i for i in range(1,6))+'\nWEB02_BRUTE_OK attempts=5 hard_bound=5'])
        before=copy.deepcopy(r);out=summarize(r)
        self.assertEqual('endpoint_reported',out['steps'][1]['status']);self.assertEqual(5,out['steps'][1]['facts']['attempts'])
        self.assertEqual(before,r)
        r['steps'][1]['stdout']+='\nATTEMPT 6 guessed_correctly=True'
        self.assertEqual('unknown',summarize(r)['steps'][1]['status'])

    def test_truncation_does_not_claim_inventory_complete(self):
        r=record('EP-01',['Image Name PID'+'x'*16384,'',''])
        out=summarize(r)['steps'][0]
        self.assertTrue(out['output_may_be_truncated']);self.assertEqual('unknown',out['status'])

    def test_reflection_alone_is_not_browser_execution(self):
        r=record('WEB-01',['','','WEB01_XSS http_reflection_recorded=True'])
        self.assertEqual('unknown',summarize(r)['steps'][2]['status'])

    def test_receiver_hash_and_interval_required(self):
        sha='a'*64;r=record('EP-03',['',f'EP03_EXFIL_SENT sha={sha} bytes=100 status=200'])
        receipt={'kind':'exfil','bytes':100,'sha256':sha,'declared_sha256':sha,'received_at':'2026-11-26T00:00:30Z'}
        r['receiver_receipts']={'receipts':[receipt]}
        self.assertEqual('corroborated',summarize(r)['steps'][1]['status'])
        receipt['received_at']='2026-11-25T00:00:30Z'
        self.assertEqual('unknown',summarize(r)['steps'][1]['status'])

    def test_cleanup_is_scoped_to_plan_and_not_hook(self):
        r=record('EP-02',['','','EP02_CLEANUP_OK namespace_removed']);r['cleanup']='not_executed'
        out=summarize(r)['cleanup']
        self.assertEqual('completed',out['plan_step']);self.assertEqual('not_executed',out['caldera_hook'])
        self.assertEqual('endpoint_reported',out['postcheck'])
