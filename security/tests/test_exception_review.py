"""Controlled fixtures for the shadow exception decision."""

from copy import deepcopy
from datetime import date
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

SECURITY = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(SECURITY), str(SECURITY.parent / '.github/devsecops')]

from control import ControlError
from exception_review import Registry, evaluate, read_registry


FINDING = {'id': 'a' * 24, 'fingerprint': 'b' * 64, 'file': 'stego-ms/example.js',
           'service': 'stego-ms', 'cwe': 'CWE-89', 'owasp_web_categories': ['A05:2025'],
           'owasp_api_categories': [], 'blocking': True}
ENTRY = {'finding_id': FINDING['id'], 'fingerprint': FINDING['fingerprint'],
         'service': FINDING['service'], 'file': FINDING['file'], 'categories': ['A05:2025'], 'cwe': 'CWE-89',
         'evidence_paths': [FINDING['file']], 'evidence_sha256': 'c' * 64, 'kind': 'false_positive',
         'status': 'approved', 'reason': 'Motivo de prueba', 'review_evidence': 'Evidencia de prueba',
         'approval': {'by': 'fixture-reviewer', 'reference': 'fixture-approval',
                      'approved_on': '2026-11-20', 'expires_on': '2026-12-20'}}
TODAY = date(2026, 12, 8)


def decide(entry=ENTRY, *, findings=None, exit_code=1, valid=True, registry=True, digest='c' * 64):
    report = {'result': {'status': 'blocked', 'security_decision': 'policy_violated'},
              'findings': [deepcopy(FINDING)] if findings is None else findings}
    snapshot = Registry('d' * 40, 'e' * 64, [deepcopy(entry)]) if registry else None

    def check():
        if not valid:
            raise ControlError('invalid report fixture')

    return evaluate(report, exit_code, check, snapshot, lambda paths: digest, TODAY)


class ExceptionReviewTests(unittest.TestCase):
    def test_authorized_false_positive_changes_shadow_decision_only(self):
        result = decide()
        self.assertEqual(result['effective_decision'], 'passed')
        self.assertEqual(result['original']['exit_code'], 1)
        self.assertEqual(len(result['authorized']), 1)
        self.assertEqual(result['remaining_blockers'], [])

    def test_pending_proposal_never_changes_effective_decision(self):
        result = decide(dict(ENTRY, status='pending', approval=None))
        self.assertEqual(result['effective_decision'], 'blocked')
        self.assertEqual(result['hypothetical_if_pending_approved']['remaining_count'], 0)
        self.assertEqual(result['rejected'][0]['reason'], 'pending_approval')

    def test_expiration_date_is_exclusive(self):
        entry = dict(ENTRY, approval=dict(ENTRY['approval'], expires_on=TODAY.isoformat()))
        self.assertEqual(decide(entry)['rejected'][0]['reason'], 'expired')

    def test_approval_fields_cannot_be_removed(self):
        entry = dict(ENTRY, approval=dict(ENTRY['approval'], by=''))
        self.assertEqual(decide(entry)['rejected'][0]['reason'], 'invalid_approval')

    def test_changed_evidence_is_not_covered(self):
        self.assertEqual(decide(digest='8' * 64)['rejected'][0]['reason'], 'evidence_changed')

    def test_identity_cannot_be_changed_or_widened(self):
        for entry in (dict(ENTRY, fingerprint='5' * 64), dict(ENTRY, categories=[]),
                      dict(ENTRY, file='stego-ms/*'), dict(ENTRY, evidence_paths=['../example.js', ENTRY['file']])):
            with self.subTest(entry=entry):
                self.assertEqual(decide(entry)['effective_decision'], 'blocked')

    def test_duplicate_exception_never_applies(self):
        registry = Registry('d' * 40, 'e' * 64, [ENTRY, ENTRY])
        report = {'result': {'status': 'blocked', 'security_decision': 'policy_violated'}, 'findings': [FINDING]}
        result = evaluate(report, 1, lambda: None, registry, lambda paths: 'c' * 64, TODAY)
        self.assertEqual([row['reason'] for row in result['rejected']], ['duplicate_exception'] * 2)
        self.assertEqual(result['effective_decision'], 'blocked')

    def test_new_finding_and_confirmed_vulnerability_remain_blocking(self):
        new = dict(FINDING, id='9' * 24)
        result = decide(findings=[FINDING, new])
        self.assertEqual(result['effective_decision'], 'blocked')
        self.assertEqual([item['id'] for item in result['remaining_blockers']], [new['id']])
        risk = dict(ENTRY, kind='accepted_risk', status='pending', approval=None)
        self.assertEqual(decide(risk)['effective_decision'], 'blocked')

    def test_model_errors_unexpected_codes_and_invalid_reports_block(self):
        for result in (decide(exit_code=2), decide(exit_code=3), decide(valid=False)):
            self.assertEqual(result['effective_decision'], 'blocked')
            self.assertEqual(result['authorized'], [])

    def test_absent_trust_blocks(self):
        self.assertEqual(decide(registry=False)['effective_decision'], 'blocked')

    def test_registry_reads_only_from_the_trusted_commit(self):
        root = Path('/trusted')
        with patch('exception_review.checkout_sha', return_value='d' * 40), patch('exception_review.git') as git:
            git.return_value = b'version: 1\nexceptions: []\n'
            registry = read_registry(root, 'd' * 40, 'f' * 40, 'a' * 40)
            self.assertEqual(registry.entries, [])
            git.assert_called_once_with(root, 'cat-file', 'blob', f'{"d" * 40}:security/security-exceptions.yml')
        with patch('exception_review.checkout_sha', return_value='d' * 40), patch('exception_review.git') as git:
            with self.assertRaises(ControlError):
                read_registry(root, 'd' * 40, 'd' * 40, 'a' * 40)
            git.assert_not_called()

    def test_registry_rejects_duplicate_yaml_keys(self):
        with patch('exception_review.checkout_sha', return_value='d' * 40), patch('exception_review.git') as git:
            git.return_value = b'version: 1\nexceptions: []\nexceptions: []\n'
            with self.assertRaises(ControlError):
                read_registry(Path('/trusted'), 'd' * 40, 'f' * 40, 'a' * 40)
