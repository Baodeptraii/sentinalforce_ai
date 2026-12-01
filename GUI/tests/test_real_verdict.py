import copy
import unittest
from engine.detection_criteria import REAL_CRITERIA, _verdict_real

ABILITY = 'sqli-union-probe-000000000012'
REV = REAL_CRITERIA[ABILITY]['source_revisions'][0]


def base_report():
    return {
        'collection': {'status': 'complete', 'mode': 'alerts_and_archives', 'truncated': False,
                       'ingest_pending': False, 'identity_policy': {'verified': True}},
        'evidence': [],
    }


def row():
    return {'index': 1, 'ability_id': ABILITY, 'source_revision': REV}


class RealVerdictTests(unittest.TestCase):
    def test_semantic_rule_requires_unique_link(self):
        report = base_report()
        report['evidence'] = [{'index': 'wazuh-alerts-x', 'document_id': 'd1',
            'rule': {'id': '31103'}, 'correlation': {'ambiguous': False, 'explicit_conflict': False, 'step_index': 1},
            'source': {'channel': 'Apache', 'event_id': 'x'}}]
        self.assertEqual(_verdict_real(row(), report, REAL_CRITERIA)[0], 'detected')

    def test_wrong_or_missing_source_revision_is_not_evaluable(self):
        report = base_report()
        for revision in ('wrong', None):
            candidate = copy.deepcopy(row()); candidate['source_revision'] = revision
            self.assertEqual(_verdict_real(candidate, report, REAL_CRITERIA)[0], 'not_evaluable')
            self.assertEqual(_verdict_real(candidate, report, REAL_CRITERIA)[1], 'source_revision_mismatch')

    def test_archives_without_expected_telemetry_do_not_become_negative(self):
        report = base_report()
        outcome = _verdict_real(row(), report, REAL_CRITERIA)
        self.assertEqual(outcome[0], 'not_evaluable')
        self.assertEqual(outcome[1], 'missing_web_telemetry_in_window')

    def test_unlinked_web_event_does_not_prove_negative(self):
        report = base_report()
        report['evidence'] = [{'index': 'wazuh-archives-x', 'document_id': 'd2',
            'source': {'channel': 'Apache', 'event_id': 'x'},
            'correlation': {'ambiguous': True, 'step_index': None, 'explicit_conflict': False}}]
        outcome = _verdict_real(row(), report, REAL_CRITERIA)
        self.assertNotEqual(outcome[0], 'no_detection_observed')

    def test_missing_conflict_metadata_does_not_link(self):
        report = base_report()
        report['evidence'] = [{'index': 'wazuh-alerts-x', 'document_id': 'd3',
            'rule': {'id': '31103'}, 'correlation': {'ambiguous': False, 'step_index': 1},
            'source': {'channel': 'Apache', 'event_id': 'x'}}]
        self.assertNotEqual(_verdict_real(row(), report, REAL_CRITERIA)[0], 'detected')


if __name__ == '__main__':
    unittest.main()
