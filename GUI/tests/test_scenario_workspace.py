import copy
import json
import unittest
from unittest.mock import patch,Mock
from engine import scenario_workspace as w, file_lifecycle as f, scenario_execution as e, behavior_evidence as b
from test_scenario_execution import fixture_context,FakeAPI


class WorkspaceTests(unittest.TestCase):
    def test_workspace_post_routes_are_reachable_and_csrf_protected(self):
        import app,io
        routes=[('/api/scenarios/'+'a'*32+'/compatible','compatible'),
                ('/api/scenarios/'+'a'*32+'/subset','subset'),('/api/scenarios/'+'a'*32+'/bundle','save_bundle'),
                ('/api/scenarios/'+'a'*32+'/file-demo','subset')]
        for path,method in routes:
            h=app.Handler.__new__(app.Handler);h.path=path;h.rfile=io.BytesIO(b'{}');h.send=Mock()
            h.headers={'X-Survey-Token':app.TOKEN,'Content-Length':'2','Host':'localhost','Origin':'http://localhost'}
            with patch.object(app,'load_config',return_value={}),patch.object(w,method,return_value={'ok':True}) as function:
                h.do_POST();function.assert_called_once()
                self.assertEqual(h.send.call_args.args[0],{'ok':True})
            h.headers['X-Survey-Token']='wrong';h.rfile=io.BytesIO(b'{}');h.send=Mock()
            with patch.object(w,method) as function:
                h.do_POST();function.assert_not_called();self.assertEqual(h.send.call_args.args[1],403)

    def test_retired_import_yaml_route_returns_404_after_csrf(self):
        import app
        body=b'{"yaml":"not read"}'
        for query,token,origin,status in (('',app.TOKEN,'http://localhost',404),
                                          ('?unused=1',app.TOKEN,'http://localhost',404),
                                          ('','wrong','http://localhost',403),
                                          ('',app.TOKEN,'http://other',403)):
            with self.subTest(query=query,status=status,origin=origin):
                h=app.Handler.__new__(app.Handler);h.path='/api/scenarios/import-yaml'+query;h.send=Mock()
                h.rfile=Mock();h.rfile.read.return_value=body
                h.headers={'X-Survey-Token':token,'Content-Length':str(len(body)),'Host':'localhost','Origin':origin}
                with patch.object(app,'load_config') as config:
                    h.do_POST()
                self.assertEqual(h.send.call_args.args[1],status)
                h.rfile.read.assert_not_called();config.assert_not_called()

    def test_workspace_asset_is_served_by_http_allowlist(self):
        import app
        handler=app.Handler.__new__(app.Handler);handler.path='/scenario-reuse.js';handler.send=Mock()
        handler.do_GET()
        self.assertIn(b'/api/scenarios/workspace',handler.send.call_args.args[0])

    def test_file_commands_reject_arbitrary_namespace(self):
        for bad in ('../other','C:\\Users','a'*31,'A'*32):
            with self.assertRaises(ValueError):f.commands(bad)
        commands=f.commands('a'*32)
        self.assertEqual(len(commands),6)
        self.assertTrue(all('Reparse point refused' in x for x in commands))
        self.assertNotIn('-Recurse',commands[-1])
        self.assertIn('Owner mismatch',commands[-1])
        self.assertIn('Unexpected file or size',commands[-1])

    def context(self):
        ctx=fixture_context();ctx['profile']['os']['name']='Microsoft Windows 10 Pro'
        ctx['plan'].update(name='Fixture',description='Fixture')
        ctx['plan']['metadata']['selection']={'sources':[]}
        return ctx

    def test_file_source_exact_match_and_tamper_rejected(self):
        ctx=f.compose(self.context(),'a'*32)
        self.assertEqual(len(ctx['steps']),6)
        row=ctx['steps'][0]
        self.assertTrue(f.reviewed(row['record'],row['executor']))
        changed=dict(row['executor'],command=row['executor']['command']+'\nGet-Process')
        self.assertFalse(f.reviewed(row['record'],changed))
        with self.assertRaises(ValueError):
            original=self.context();original['evidence']['verified']=False;f.compose(original,'a'*32)
        with self.assertRaises(ValueError):
            original=self.context();original['blockers']=['Target của plan/profile/policy không trùng khớp.'];f.compose(original,'a'*32)

    def test_file_preflight_has_six_steps_and_no_dispatch(self):
        ctx=f.compose(self.context(),'a'*32);api=FakeAPI(fixture_context())
        config={'allowed_networks':['192.168.1.0/24'],'execution_policy':'reviewed_only'}
        with patch.object(e,'pending',return_value=[]),patch.object(e,'pending_recovery',return_value=[]):
            value=e.preflight('a'*32,config,api=api,context=ctx)
        self.assertTrue(value['ready'],value['blockers'])
        self.assertEqual(value['fixed_case'],'FILE-06')
        self.assertTrue(all(method=='GET' for _,method,_ in api.calls))
        ctx['steps'][0]['executor']['command']+='\nGet-Process'
        with patch.object(e,'pending',return_value=[]),patch.object(e,'pending_recovery',return_value=[]):
            value=e.preflight('a'*32,config,api=api,context=ctx)
        self.assertFalse(value['ready'])

    def test_subset_only_known_independent_inventory(self):
        ctx=self.context();self.assertEqual(w.independent_indices(ctx),[1])
        for field,value in [('cleanup',['delete']),('payloads',['p']),('command','Get-Process; hostname')]:
            changed=copy.deepcopy(ctx);changed['steps'][0]['executor'][field]=value
            self.assertEqual(w.independent_indices(changed),[])
        ctx['blockers']=['changed revision'];self.assertEqual(w.independent_indices(ctx),[])

    def test_file_verifier_rejects_foreign_run_and_does_not_claim_soc_detection(self):
        record={'scenario_job_id':'a'*32,'preflight':{'fixed_case':'FILE-06','steps':[{'source_ability_id':x} for x in f.IDS]},
                'steps':[{'index':6,'state':'completed','exit_code':'0','stdout':json.dumps({'kind':'file_lifecycle_v1','run_id':'a'*32,'step':6,'ok':True,'facts':{'namespace_removed':True}})}]}
        result=b.summarize(record);self.assertEqual(result['steps'][0]['status'],'endpoint_reported')
        self.assertEqual(result['cleanup']['plan_step'],'completed')
        record['scenario_job_id']='b'*32
        self.assertEqual(b.summarize(record)['steps'][0]['status'],'unknown')
