import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from control import ControlError, read_json
from evidence import stage_test_file
from security_control import SECTIONS, validate_analysis, verify_bundle
from tests_control import validate_summary


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)

    def test_absent_vulnminer_bundle_blocks(self):
        with self.assertRaises(FileNotFoundError):
            verify_bundle(self.root)

    def test_duplicate_json_keys_are_rejected(self):
        source = self.root / 'data.json'
        source.write_text('{"result": 0, "result": 1}', encoding='utf-8')
        with self.assertRaises(ControlError):
            read_json(source)

    def test_report_wrapper_preserves_bytes_and_checks_exit_consistency(self):
        source = self.root / 'data.json'
        destination = self.root / 'artifact.json'
        # Only exercise the wrapper. The official field mappings require the vendor report.
        source.write_bytes(json.dumps(dict.fromkeys(SECTIONS)).encode())
        adapter = SimpleNamespace(validate_report=lambda *args, **kwargs: 1)
        self.assertEqual(validate_analysis(source, destination, adapter, {}, 1), 1)
        self.assertEqual(source.read_bytes(), destination.read_bytes())
        with self.assertRaises(ControlError):
            validate_analysis(source, destination, adapter, {}, 0)

    def test_report_wrapper_rejects_missing_evidence_and_sensitive_output(self):
        adapter = SimpleNamespace(validate_report=lambda *args, **kwargs: 0)
        source, destination = self.root / 'report.json', self.root / 'artifact.json'
        with self.assertRaises(FileNotFoundError):
            validate_analysis(source, destination, adapter, {}, 0)
        source.write_text('-----BEGIN PRIVATE KEY-----x-----END PRIVATE KEY-----', encoding='utf-8')
        with self.assertRaises(ControlError):
            validate_analysis(source, destination, adapter, {}, 0)
        self.assertFalse(destination.exists())

    def test_test_log_redacts_ephemeral_password_and_private_key(self):
        source, destination = self.root / 'raw.log', self.root / 'artifact.log'
        source.write_text(f'check 1\n{"a" * 64}\n-----BEGIN PRIVATE KEY-----\nkey\n-----END PRIVATE KEY-----\n',
                          encoding='utf-8')
        stage_test_file(source, destination)
        self.assertEqual(destination.read_text(encoding='utf-8'), 'check 1\n[REDACTED]\n[REDACTED]\n')

    def test_executor_cannot_pass_with_empty_success_summary(self):
        (self.root / 'summary.json').write_text(json.dumps({
            'profile': 'main', 'result': 'passed', 'exit_code': 0,
            'omitted_suites': [], 'infrastructure_errors': [], 'controls': [], 'suites': [],
        }), encoding='utf-8')
        with self.assertRaises(ControlError):
            validate_summary(self.root, 'main', None)
