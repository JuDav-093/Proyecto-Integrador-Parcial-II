"""Contract tests using the supplier's unchanged Windows and Ubuntu reports."""

from copy import deepcopy
import json
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory
import unittest

BUNDLE = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(BUNDLE), str(BUNDLE.parent / '.github/devsecops')]

from control import ControlError, gate_reasons, read_json
from security_control import scan_accepted, validate_analysis, verify_bundle
import vulnminer_contract as contract


# verification.json lists a different Windows run. Pin the commits from the hashed samples.
WINDOWS_EXAMPLE_COMMITS = (
    'dad3a03282a206645582d058b2a997594e611445',
    'cdec9aaadfb2e7449c6d5380fb8be1eb447c4239',
    'bc0471f8ef7d2bfc6a94526c59d447c70391fde5',
    '2c91c2f8f0b5bc24e41e208eab956fd0265ae742',
)


class ReportContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hashes = verify_bundle(BUNDLE)
        cls.verification = read_json(BUNDLE / 'verification.json')

    def example(self, platform, code):
        directory = BUNDLE / 'examples'
        if platform == 'ubuntu':
            directory /= 'ubuntu'
        source = directory / f'exit-{code}.json'
        recorded = self.verification[platform]['cases'][code]
        base, head = (WINDOWS_EXAMPLE_COMMITS[code:code + 2] if platform == 'windows'
                      else (recorded['base_sha'], recorded['head_sha']))
        expected = {'bundle_hashes': self.hashes, 'base_sha': base, 'analyzed_sha': head, 'comparison_sha': base,
                    'mode': 'incremental', 'repo': 'espe/demo-ci', 'pr_number': 1,
                    'version': '2.1.0', 'model_version': '2.0.1', 'schema_version': '1.0',
                    'policy_sha256': self.hashes['security-policy.yml']}
        return source, expected, recorded['summary']['findings_blocking']

    def test_all_six_reports_match_recorded_outcomes_and_preserve_bytes(self):
        for platform in ('windows', 'ubuntu'):
            for code in (0, 1, 2):
                with self.subTest(platform=platform, code=code), TemporaryDirectory() as output:
                    source, expected, blocking = self.example(platform, code)
                    destination = Path(output) / source.name
                    self.assertEqual(validate_analysis(source, destination, contract, expected, code), blocking)
                    self.assertEqual(source.read_bytes(), destination.read_bytes())

    def test_inconsistent_metadata_summary_and_policy_are_rejected(self):
        source, expected, _ = self.example('ubuntu', 1)
        original = read_json(source)
        mutations = [
            (('schema_version',), '9.0'), (('metadata', 'vulnminer_version'), '2.0.1'),
            (('metadata', 'base_sha'), 'a' * 40), (('metadata', 'head_sha'), 'b' * 40),
            (('metadata', 'merge_base_sha'), 'c' * 40), (('metadata', 'mode'), 'full'),
            (('metadata', 'dataset_sha256'), 'b' * 64), (('metadata', 'model_version'), '2.0.0'),
            (('metadata', 'model_artifact_sha256', 'binary_classifier.joblib'), 'c' * 64),
            (('metadata', 'policy', 'sha256'), 'd' * 64), (('metadata', 'policy', 'uncategorized'), 'warn'),
            (('metadata', 'started_at_utc'), 'not-a-date'), (('summary', 'findings_total'), 99),
            (('summary', 'findings_blocking'), 99), (('result', 'blocking_reasons'), []),
        ]
        for fields, value in mutations:
            with self.subTest(fields=fields):
                report = deepcopy(original)
                section = report
                for field in fields[:-1]:
                    section = section[field]
                section[fields[-1]] = value
                with self.assertRaises(ControlError):
                    contract.validate_report(report, expected=expected, exit_code=1)

    def test_inconsistent_and_unexpected_process_codes_preserve_evidence(self):
        source, expected, _ = self.example('windows', 1)
        with TemporaryDirectory() as output:
            destination = Path(output) / source.name
            for code in (0, 2, 3, -1):
                with self.subTest(code=code), self.assertRaises(ControlError):
                    validate_analysis(source, destination, contract, expected, code)
                self.assertEqual(source.read_bytes(), destination.read_bytes())

    def test_missing_or_invalid_report_cannot_be_approved(self):
        _, expected, _ = self.example('ubuntu', 0)
        with TemporaryDirectory() as output:
            source = Path(output) / 'invalid.json'
            destination = Path(output) / 'analisis-ci.json'
            with self.assertRaises(FileNotFoundError):
                validate_analysis(source, destination, contract, expected, 0)
            source.write_text('{"result":', encoding='utf-8')
            with self.assertRaises(json.JSONDecodeError):
                validate_analysis(source, destination, contract, expected, 0)
            self.assertEqual(source.read_bytes(), destination.read_bytes())
        self.assertFalse(scan_accepted({'exit_code': 0, 'report_valid': False, 'status': 'invalid-evidence'}))

    def test_only_authentic_passing_outcome_meets_security_job_condition(self):
        for code in (0, 1, 2):
            source, expected, _ = self.example('ubuntu', code)
            report = read_json(source)
            contract.validate_report(report, expected=expected, exit_code=code)
            scan = {'exit_code': code, 'report_valid': True,
                    'status': ('passed', 'blocked', 'execution-error')[code]}
            self.assertEqual(scan_accepted(scan), code == 0)
            if code:
                self.assertIn('security: estado failure', gate_reasons({'security': {'result': 'failure'}}))
        self.assertFalse(scan_accepted({'exit_code': 3, 'report_valid': True, 'status': 'passed'}))

    def test_tampering_with_supplier_or_consumer_inputs_fails_integrity(self):
        for name in ('security-policy.yml', 'vulnminer-2.1.0-py3-none-any.whl',
                     'SHA256SUMS', 'model-manifest.json', 'vulnminer_contract.py'):
            with self.subTest(name=name), TemporaryDirectory() as output:
                copy = Path(output) / 'bundle'
                shutil.copytree(BUNDLE, copy, ignore=shutil.ignore_patterns('__pycache__'))
                with (copy / name).open('ab') as stream:
                    stream.write(b'tampered')
                with self.assertRaises(ControlError):
                    verify_bundle(copy)
