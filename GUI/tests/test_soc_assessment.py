import copy
import io
import json
import unittest
import ast
import re
from pathlib import Path
from urllib.parse import urlsplit
from xml.etree import ElementTree
from zipfile import ZipFile

import test_evaluate_soc_suite as archive_tests
from engine import soc_assessment as assessment
from tools import evaluate_soc_suite as soc


assessment_pages = ('overview', 'coverage', 'attacks', 'evidence', 'recommendations')


class CampaignTests(unittest.TestCase):
    setUp = archive_tests.ArchivedSuiteTests.setUp
    fixture = archive_tests.ArchivedSuiteTests.fixture

    def test_dashboard_inventory_does_not_add_outside_runs_to_assessment(self):
        self.fixture(1, [soc.DETECTED])
        self.fixture(2, [soc.ABSENT])
        self.manifest['cases'].pop()
        data = self.snapshot()
        self.assertEqual(data['attempted'], 1)
        self.assertEqual(data['run_inventory']['journals'], 2)
        self.assertEqual(sum(r['outcome']=='outside_suite' for r in data['run_inventory']['rows']), 1)
        for screen in assessment_pages:
            self.assertIn(data['snapshot_id'][:12], assessment.render_html(data, screen).decode())
        self.assertEqual(data['run_inventory']['journals'], 2)

    def test_dashboard_inventory_rejects_wrong_journal_identity(self):
        ident = self.fixture(1, [soc.DETECTED])
        path = self.root / 'executions' / ident / 'execution_result.json'
        value = json.loads(path.read_text())
        value['id'] = 'f'*32
        path.write_text(json.dumps(value))
        data = self.snapshot()
        self.assertEqual(data['run_inventory']['journals'], 0)
        self.assertEqual(data['run_inventory']['unreadable'], 1)

    def test_user_summary_does_not_turn_unresolved_runs_into_missed_attacks(self):
        self.fixture(1, [soc.UNKNOWN])
        data = self.snapshot()
        answers = assessment.user_answers(data)
        self.assertEqual(len(answers), 6)
        self.assertIn('Chưa thể kết luận', answers[0][1])
        self.assertNotIn('0%', answers[0][1])
        self.assertIn('chưa có trường hợp đủ bằng chứng', answers[2][1])

    def test_user_summary_reports_measured_detection_when_available(self):
        self.fixture(1, [soc.DETECTED])
        data = self.snapshot()
        self.assertIn('1/1 lượt', assessment.user_answers(data)[0][1])
        self.assertIn('1.0 giây', assessment.user_answers(data)[3][1])
    def snapshot(self):
        path = self.root / 'manifest.json'
        path.write_text(json.dumps(self.manifest), encoding='utf-8')
        return assessment.snapshot(self.root, path)

    def test_repeat_scenario_is_allowed_but_duplicate_execution_is_not(self):
        self.fixture(1, [soc.DETECTED])
        self.fixture(2, [soc.ABSENT])
        self.manifest['cases'][1]['scenario_id'] = self.manifest['cases'][0]['scenario_id']
        soc.validated_manifest(self.manifest)
        bad = copy.deepcopy(self.manifest)
        bad['cases'][1]['execution_id'] = bad['cases'][0]['execution_id']
        with self.assertRaises(ValueError):
            soc.validated_manifest(bad)

    def test_success_label_without_independent_proof_is_not_detected(self):
        self.fixture(1, [soc.DETECTED], report_mutation=lambda r: r.pop('behavior_verification'))
        data = self.snapshot()
        self.assertEqual(data['distribution'][soc.UNKNOWN], 1)
        self.assertEqual(data['behaviors'][0]['reason'], 'independent_proof_missing')

    def test_attempted_denominator_does_not_invent_runs_from_missing_journals(self):
        self.fixture(1, [soc.DETECTED])
        ident = self.fixture(2, [soc.ABSENT])
        (self.root / 'executions' / ident / 'execution_result.json').unlink()
        data = self.snapshot()
        self.assertEqual((data['listed'], data['attempted'], data['start_unconfirmed']), (2, 1, 1))
        self.assertEqual(sum(data['distribution'].values()), data['attempted'])
        self.assertEqual(data['fully_detected_all'], soc.fraction(1, 1))
        self.assertEqual(len(data['cases']), 2)

    def test_html_word_and_json_share_snapshot_and_are_deterministic(self):
        self.fixture(1, [soc.DETECTED, soc.ABSENT])
        data = self.snapshot()
        self.assertEqual(data, self.snapshot())
        doc = assessment.render_docx(data)
        self.assertEqual(doc, assessment.render_docx(data))
        with ZipFile(io.BytesIO(doc)) as z:
            for name in z.namelist():
                if not name.endswith('.png'):
                    ElementTree.fromstring(z.read(name))
            xml = z.read('word/document.xml').decode()
        page = assessment.render_html(data).decode()
        for title, _, _ in assessment.portfolio_sections(data)[0]:
            self.assertIn(title, xml)
        self.assertIn(data['snapshot_id'], xml)
        self.assertIn(data['snapshot_id'][:12], page)
        self.assertIn(data['snapshot_id'], page)
        self.assertEqual(data['latency']['median_seconds'], 1)

    def test_screens_have_no_inline_style_or_script(self):
        self.fixture(1, [soc.DETECTED])
        data = self.snapshot()
        for screen in assessment_pages:
            page = assessment.render_html(data, screen, {'case': 'EP01'}).decode()
            self.assertNotRegex(page, r'<script(?![^>]*\ssrc=)|\sstyle=|\son[a-z]+=')

    def test_aggregate_includes_every_saved_run(self):
        self.fixture(1, [soc.DETECTED])
        self.fixture(2, [soc.ABSENT])
        data = self.snapshot()
        self.assertEqual(len(data['portfolio']['runs']), data['run_inventory']['journals'])
        page = assessment.render_html(data).decode()
        self.assertIn('Lần chạy', page)
        self.assertNotIn('Hệ thống chấm thế nào', page)

    def test_malformed_report_does_not_break_the_aggregate(self):
        self.fixture(1, [soc.DETECTED])
        report_path = next(self.root.glob('telemetry_reports/*/report.json'))
        report = json.loads(report_path.read_text(encoding='utf-8'))
        report['collection'] = 'x'
        report['evidence'] = [{'document_id': 'd1', 'index': 'wazuh-alerts-1', 'rule': 'x'}]
        report['behavior_tracking'] = 'x'
        report_path.write_text(json.dumps(report), encoding='utf-8')
        page = assessment.render_html(self.snapshot()).decode()
        self.assertIn('<h1>', page)

    def test_live_snapshot_refreshes_when_a_run_changes(self):
        self.fixture(1, [soc.DETECTED])
        (self.root / 'tools').mkdir(exist_ok=True)
        (self.root / 'tools' / 'soc_suite_manifest.json').write_text(json.dumps(self.manifest), encoding='utf-8')
        first = assessment.live(self.root)
        self.assertIs(first, assessment.live(self.root))
        self.fixture(2, [soc.ABSENT])
        second = assessment.live(self.root)
        self.assertNotEqual(first['version'], second['version'])
        self.assertEqual(len(second['portfolio']['runs']), len(first['portfolio']['runs']) + 1)
        self.assertIn('data-version="' + second['version'] + '"', assessment.render_html(second).decode())

    def test_stage_counts_each_step_once(self):
        from engine import soc_model
        run = {'id': 'r', 'docs': [], 'time': '', 'name': 'x', 'state': 'completed', 'agent': '', 'window': '',
               'steps': [{'index': 1, 'name': 'a', 'state': 'completed', 'finished_at': '', 'role': 'test',
                          'techniques': ['T1059.003', 'T1047'], 'verdict': 'det', 'reason': '', 'alerts': []}]}
        stage = soc_model.model({'snapshot_id': 'a' * 64, 'portfolio': {'runs': [run], 'rule_info': {}}})['stages'][0]
        self.assertEqual((stage['steps'], stage['counts']['det']), (1, 1))

    def test_step_tiers_and_run_selection(self):
        from engine import soc_model
        info = {'900': {'mitre': ['T1059.001'], 'level': 5}, '901': {'mitre': ['T1087'], 'level': 3}, '902': {'mitre': [], 'level': 3}}
        def step(rules, techs=('T1059.003',), verdict=None, role='test', state='completed', index=1):
            return {'index': index, 'name': 's', 'state': state, 'finished_at': '', 'role': role, 'techniques': list(techs), 'verdict': verdict, 'reason': '',
                    'alerts': [{'rule_id': r, 'timestamp': '', 'generic': r in soc_model.GENERIC} for r in rules]}
        self.assertEqual(soc_model.step_tier(step(['900']), info), 'det')
        self.assertEqual(soc_model.step_tier(step(['901']), info), 'spec')
        self.assertEqual(soc_model.step_tier(step(['902', '67027']), info), 'seen')
        self.assertEqual(soc_model.step_tier(step([]), info), 'none')
        self.assertEqual(soc_model.step_tier(step(['900'], verdict='miss'), info), 'none')
        def run(rid, steps):
            return {'id': rid, 'docs': [], 'time': '', 'name': rid, 'state': 'completed', 'agent': '', 'window': '', 'steps': steps}
        runs = [run('a', [step(['900'])]), run('b', [step([], state='failed')]), run('c', [step(['902'], role='setup')])]
        m = soc_model.model({'snapshot_id': 'a' * 64, 'portfolio': {'runs': runs, 'rule_info': info}})
        self.assertEqual([r['id'] for r in m['runs']], ['a'])
        self.assertEqual((m['totals']['dropped_no_step'], m['totals']['dropped_no_evidence']), (1, 1))

    def test_time_window_uses_utc7_and_rescoring(self):
        from datetime import datetime, timezone
        from engine import soc_model
        info = {'900': {'mitre': ['T1059.001'], 'level': 5}}
        def run(rid, when, rules):
            step = {'index': 1, 'name': 's', 'state': 'completed', 'finished_at': when, 'role': 'test', 'techniques': ['T1059.003'], 'verdict': None,
                    'reason': '', 'alerts': [{'rule_id': r, 'timestamp': when, 'generic': r in soc_model.GENERIC} for r in rules]}
            return {'id': rid, 'docs': [], 'time': when, 'name': rid, 'state': 'completed', 'agent': '', 'window': '', 'steps': [step]}
        # 17:30 UTC on 1 Dec is 00:30 on 2 Dec in Vietnam
        runs = [run('a', '2026-12-01T17:30:00+00:00', ['900']), run('b', '2026-12-02T03:00:00+00:00', ['67027'])]
        data = {'snapshot_id': 'a' * 64, 'portfolio': {'runs': runs, 'rule_info': info}}
        now = datetime(2026, 12, 3, 5, 0, tzinfo=timezone.utc)
        w = soc_model.parse_window({'from': '2026-12-02T00:00', 'to': '2026-12-02T00:59'}, now)
        self.assertEqual([r['id'] for r in soc_model.model(data, w)['runs']], ['a'])
        w = soc_model.parse_window({'from': '2026-12-02T01:00', 'to': '2026-12-02T23:59'}, now)
        self.assertEqual([r['id'] for r in soc_model.model(data, w)['runs']], ['b'])
        self.assertEqual(soc_model.model(data, soc_model.parse_window({}, now))['totals']['runs'], 2)
        self.assertEqual(soc_model.model(data, soc_model.parse_window({'range': '24h'}, now))['totals']['runs'], 0)
        self.assertEqual(soc_model.model(data, soc_model.parse_window({'range': '7d'}, now))['totals']['runs'], 2)
        bad = soc_model.parse_window({'from': 'nonsense'}, now)
        self.assertTrue(bad['error'] and not bad['active'])
        reversed_ = soc_model.parse_window({'from': '2026-12-03T00:00', 'to': '2026-12-02T00:00'}, now)
        self.assertTrue(reversed_['error'] and not reversed_['active'])
        days = soc_model.trend(data)
        self.assertEqual([d['day'] for d in days], ['2026-12-02'])
        self.assertEqual(days[0]['steps'], 2)
        self.assertEqual(days[0]['cum_steps'], 2)

    def test_time_filter_renders_on_every_screen_and_carries_into_links(self):
        from engine import soc_model
        step = {'index': 1, 'name': 's', 'state': 'completed', 'finished_at': '2026-12-02T03:00:00+00:00', 'role': 'test', 'techniques': ['T1082'],
                'verdict': None, 'reason': '', 'alerts': []}
        run = {'id': 'r', 'docs': [], 'time': '2026-12-02T03:00:00+00:00', 'name': 'r', 'state': 'completed', 'agent': '', 'window': '', 'steps': [step]}
        data = {'snapshot_id': 'a' * 64, 'portfolio': {'runs': [run], 'rule_info': {}}}
        q = {'from': '2026-12-02T00:00', 'to': '2026-12-02T23:59'}
        for screen in assessment_pages:
            page = assessment.render_html(data, screen, q).decode()
            self.assertIn('name="from"', page)
            self.assertIn('UTC+7', page)
            self.assertIn('from=2026-12-02T00%3A00', page)
        empty = assessment.render_html(data, 'overview', {'from': '2030-01-01T00:00'}).decode()
        self.assertIn('Không có lần chạy nào', empty)
        self.assertTrue(assessment.render_docx(data, q))

    def test_signature_moves_when_rule_inventory_is_refreshed(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'review').mkdir()
            (root / 'executions').mkdir()
            (root / 'telemetry_reports').mkdir()
            before = assessment.signature(root)
            (root / 'review' / 'rule_inventory.json').write_text('{"rules": []}', encoding='utf-8')
            self.assertNotEqual(before, assessment.signature(root))

    def test_every_screen_renders_with_an_empty_portfolio(self):
        empty = {'snapshot_id': 'a' * 64, 'portfolio': {'runs': [], 'rule_info': {}}}
        for screen in assessment_pages:
            self.assertIn(b'<h1>', assessment.render_html(empty, screen))
        self.assertTrue(assessment.render_docx(empty))

    def test_recommendations_cover_each_technique_without_a_match(self):
        from engine import soc_model
        info = {'900': {'mitre': ['T1059.001'], 'level': 5}}
        def run(rid, tech, rules):
            step = {'index': 1, 'name': tech, 'state': 'completed', 'finished_at': '', 'role': 'test', 'techniques': [tech], 'verdict': None, 'reason': '',
                    'alerts': [{'rule_id': r, 'timestamp': '', 'generic': r in soc_model.GENERIC} for r in rules]}
            return {'id': rid, 'docs': [], 'time': '', 'name': rid, 'state': 'completed', 'agent': '', 'window': '', 'steps': [step]}
        runs = [run('a', 'T1059.003', ['900']), run('b', 'T1082', ['67027']), run('c', 'T1016', [])]
        m = soc_model.model({'snapshot_id': 'a' * 64, 'portfolio': {'runs': runs, 'rule_info': info}})
        self.assertEqual([r['technique'] for r in m['tech_recs']], ['T1016', 'T1082'])
        self.assertEqual([r['level'] for r in m['tech_recs']], ['Cao', 'Trung bình'])

    def test_overall_grade_uses_weighted_pillars_and_gates(self):
        from collections import Counter
        from engine import soc_model
        rules = Counter({'67027': 86, '900': 14})
        weak = soc_model.overall(Counter({'det': 7, 'spec': 44, 'seen': 139, 'none': 9}), 9, rules)
        self.assertEqual((weak['grade'], weak['score']), ('Kém', 45))
        self.assertTrue(weak['notes'] and weak['todo'])
        strong = soc_model.overall(Counter({'det': 70, 'spec': 20, 'seen': 8, 'none': 2}), 12, Counter({'900': 90, '67027': 10}))
        self.assertEqual(strong['grade'], 'Tốt')
        gated = soc_model.overall(Counter({'det': 40, 'spec': 20, 'seen': 35, 'none': 5}), 14, Counter({'900': 100}))
        self.assertEqual(gated['grade'], 'Trung bình')
        self.assertIsNone(soc_model.overall(Counter(), 0, Counter()))

    def test_overview_shows_one_overall_card_and_word_matches(self):
        self.fixture(1, [soc.DETECTED])
        data = self.snapshot()
        page = assessment.render_html(data).decode()
        self.assertEqual(page.count('id="overall"') + page.count('Đánh giá toàn hệ thống</h3>') - 1, page.count('id="overall"'))
        self.assertNotIn('soc-overall-card', page)

    def test_report_escapes_untrusted_text(self):
        self.fixture(1, [soc.DETECTED])
        data = self.snapshot()
        data['scope'] = '<script>alert(1)</script>'
        self.assertNotIn('<script>', assessment.render_html(data).decode())

    def test_partial_requires_all_objectives_resolved(self):
        self.fixture(1, [soc.DETECTED, soc.UNKNOWN])
        data = self.snapshot()
        self.assertEqual(data['cases'][0]['outcome'], soc.UNKNOWN)
        self.assertEqual(data['cases'][0]['detected'], 1)

    def test_export_remains_pinned_after_new_snapshot(self):
        self.fixture(1, [soc.DETECTED])
        first = assessment.remember(self.snapshot())
        self.fixture(2, [soc.ABSENT])
        second = assessment.remember(self.snapshot())
        self.assertNotEqual(first['snapshot_id'], second['snapshot_id'])
        self.assertEqual(assessment.recalled(first['snapshot_id']), first)
        returned = assessment.recalled(first['snapshot_id'])
        returned['attempted'] = 500
        self.assertEqual(assessment.recalled(first['snapshot_id'])['attempted'], 1)

    def test_missing_report_keeps_started_execution_in_denominator(self):
        ident = self.fixture(1, [soc.DETECTED])
        (self.root / 'telemetry_reports' / ident / 'report.json').unlink()
        data = self.snapshot()
        self.assertEqual(data['attempted'], 1)
        self.assertEqual(data['distribution'][soc.UNKNOWN], 1)

    def test_unknown_repetition_is_not_hidden_by_positive(self):
        self.fixture(1, [soc.DETECTED, soc.UNKNOWN], repeats=True)
        self.assertEqual(self.snapshot()['cases'][0]['outcome'], soc.UNKNOWN)

    def test_proof_outside_execution_interval_is_rejected(self):
        def mutate(report):
            report['behavior_verification']['steps'][0]['event_time'] = '2025-01-01T00:00:00Z'
        self.fixture(1, [soc.DETECTED], report_mutation=mutate)
        self.assertEqual(self.snapshot()['behaviors'][0]['reason'], 'independent_proof_missing')

    def test_wrong_host_alert_cannot_prove_detection(self):
        self.fixture(1, [soc.DETECTED], report_mutation=lambda r: r['evidence'][0]['agent'].update(id='002'))
        self.assertEqual(self.snapshot()['behaviors'][0]['reason'], 'matching_evidence_not_verified')

    def test_tampered_ground_truth_cannot_prove_detection(self):
        self.fixture(1, [soc.DETECTED])
        path = next((self.root / 'ground_truth').glob('*.json'))
        path.write_text('{}', encoding='utf-8')
        self.assertEqual(self.snapshot()['behaviors'][0]['reason'], 'independent_proof_missing')

    def test_alert_claimed_by_two_runs_requires_review_in_both(self):
        self.fixture(1, [soc.DETECTED])
        def shared(report):
            report['evidence'][0]['document_id'] = 'doc-1-1'
            report['behavior_tracking']['evaluation']['rows'][0]['evidence'][0]['document_id'] = 'doc-1-1'
        self.fixture(2, [soc.DETECTED], report_mutation=shared)
        data = self.snapshot()
        self.assertEqual(data['distribution'][soc.UNKNOWN], 2)
        self.manifest['cases'].reverse()
        self.assertEqual(self.snapshot()['distribution'], data['distribution'])

    def test_http_routes_use_pinned_snapshot_without_loading_execution_app(self):
        self.fixture(1, [soc.DETECTED])
        data = self.snapshot()
        tools = self.root / 'tools'
        tools.mkdir()
        (tools / 'soc_suite_manifest.json').write_text(json.dumps(self.manifest), encoding='utf-8')
        tree = ast.parse((Path(assessment.__file__).parents[1] / 'app.py').read_text(encoding='utf-8'))
        handler = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'Handler')
        method = next(n for n in handler.body if isinstance(n, ast.FunctionDef) and n.name == 'do_GET')
        namespace = {'ROOT': self.root, 're': re, 'urlsplit': urlsplit}
        exec(compile(ast.Module(body=[method], type_ignores=[]), 'assessment_route_test', 'exec'), namespace)
        class Request:
            def send(self, body, status=200, **headers):
                return body, status, headers
        request = Request()
        request.path = '/assessment.html'
        page, status, _ = namespace['do_GET'](request)
        self.assertEqual(status, 200)
        self.assertIn(data['snapshot_id'].encode(), page)
        request.path = '/api/soc-assessment/' + data['snapshot_id'] + '/report.docx'
        doc, status, headers = namespace['do_GET'](request)
        self.assertEqual(status, 200)
        self.assertEqual(doc, assessment.render_docx(data))
        self.assertEqual(headers['attachment'], 'soc-assessment.docx')
        request.path = '/api/soc-assessment/' + 'f' * 64
        _, status, _ = namespace['do_GET'](request)
        self.assertEqual(status, 409)


if __name__ == '__main__':
    unittest.main()
