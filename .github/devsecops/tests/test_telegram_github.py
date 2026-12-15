import hashlib
from io import BytesIO
import json
import unittest
from unittest.mock import Mock, patch
import zipfile

from control import ControlError
from security_control import VERSION, WHEEL_SHA256
from telegram_github import GitHub, WORKFLOW, archive_files, collect_message
from telegram_notice import MODELS, POLICY_SHA256


HEAD, BASE, MERGE, TRUSTED, DEFAULT = (letter * 40 for letter in 'abcde')
REPOSITORY = 'DSS/example'


def encode(document):
    return json.dumps(document).encode()


def pack(files):
    stream = BytesIO()
    with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        for name, contents in files.items():
            archive.writestr(name, contents)
    return stream.getvalue()


def fixture():
    head = {'ref': 'feature/demo', 'sha': HEAD, 'repo': {'id': 3}}
    base = {'ref': 'dev', 'sha': BASE, 'repo': {'id': 3}}
    run = {'id': 123, 'run_attempt': 2, 'repository': {'id': 3, 'full_name': REPOSITORY},
           'workflow_id': 8, 'event': 'pull_request', 'status': 'completed', 'conclusion': 'failure',
           'head_sha': HEAD, 'head_branch': head['ref'], 'head_repository': {'id': 3}, 'path': WORKFLOW,
           'actor': {'login': 'runner-actor'}, 'pull_requests': [{'number': 6, 'head': head, 'base': base}]}
    event = {'action': 'completed', 'repository': run['repository'], 'workflow_run': run}
    finding = {'id': '1' * 24, 'fingerprint': '2' * 64, 'service': 'stego-ms', 'severity': 'Informativa',
               'verification_status': 'Pendiente de revisión', 'blocking': True,
               'owasp_web_categories': [], 'owasp_api_categories': [], 'category_scores': {},
               'blocking_reasons': ['uncategorized_finding']}
    report = {'schema_version': '1.0', 'scope': {}, 'files': {}, 'comparison': {}, 'findings': [finding],
              'metadata': {'repository': REPOSITORY, 'actor': 'runner-actor', 'pr_number': 6,
                           'source_branch': head['ref'], 'target_branch': base['ref'], 'base_sha': BASE,
                           'head_sha': MERGE, 'run_id': '123', 'mode': 'incremental', 'vulnminer_version': VERSION,
                           'model_version': '2.0.1', 'model_artifact_sha256': MODELS,
                           'policy': {'sha256': POLICY_SHA256}},
              'summary': {'analysis_errors': 0, 'findings_total': 1, 'findings_blocking': 1, 'findings_nonblocking': 0},
              'result': {'exit_code': 1, 'status': 'blocked', 'security_decision': 'policy_violated', 'errors': []}}
    data = encode(report)
    scan = {'exit_code': 1, 'status': 'blocked', 'report_valid': True, 'analyzed_sha': MERGE,
            'requested_sha': MERGE, 'base_sha': BASE, 'blocking': 1, 'report_sha256': hashlib.sha256(data).hexdigest()}
    execution = {'run_id': '123', 'run_attempt': '2', 'trusted_sha': TRUSTED, 'workflow_sha': MERGE,
                 'integration_sha': MERGE, 'profile': 'dev', 'version': VERSION,
                 'policy_sha256': POLICY_SHA256, 'wheel_sha256': WHEEL_SHA256,
                 'scans': {'head': {'exit_code': 0}, 'merge': scan}}
    security_zip = pack({'security-execution.json': encode(execution), 'merge/scan-execution.json': encode(scan),
                         'merge/analisis-ci.json': data})
    decision = {'run_id': '123', 'run_attempt': '2',
                'summary': {'Estado final': 'Rechazado', 'Merge del evento': MERGE, 'Head del PR': HEAD,
                            'Rama de origen': head['ref'], 'Rama de destino': base['ref']},
                'controls': {'security': {'result': 'failure', 'outputs': {
                    'artifact_id': '11', 'artifact_digest': hashlib.sha256(security_zip).hexdigest()}}}}
    gate_zip = pack({'gate.json': encode(decision)})

    def listing(id_, name, data):
        return {'total_count': 1, 'artifacts': [{'id': id_, 'name': name, 'expired': False,
                 'size_in_bytes': len(data), 'digest': f'sha256:{hashlib.sha256(data).hexdigest()}',
                 'workflow_run': {'id': 123, 'repository_id': 3, 'head_sha': HEAD}}]}

    def job(name, conclusion, step):
        return {'name': name, 'run_id': 123, 'conclusion': conclusion,
                'steps': [{'name': step, 'conclusion': 'success'}]}

    responses = {
        'actions/runs/123/attempts/2': run, 'actions/workflows/devsecops.yml': {'id': 8, 'path': WORKFLOW},
        'actions/runs/123/attempts/2/jobs?per_page=100': {'total_count': 3, 'jobs': [
            job('DevSecOps Gate', 'failure', 'Guardar decisión del Gate'),
            job('VULNMINER DSS', 'failure', 'Guardar evidencia del análisis'),
            job('Validación de ramas DSS', 'success', 'Guardar validación de ramas')]},
        'pulls/6': {'number': 6, 'state': 'open', 'head': head, 'base': base,
                    'merge_commit_sha': MERGE, 'user': {'login': 'pr-author'}},
        'actions/runs/123/artifacts?name=dss-gate-2&per_page=2': listing(10, 'dss-gate-2', gate_zip),
        'actions/runs/123/artifacts?name=dss-security-2&per_page=2': listing(11, 'dss-security-2', security_zip),
        'git/ref/heads/ci-trusted': {'ref': 'refs/heads/ci-trusted', 'object': {'sha': TRUSTED}},
        f'git/commits/{MERGE}': {'sha': MERGE, 'parents': [{'sha': BASE}, {'sha': HEAD}]},
    }
    responses.update({f'contents/{WORKFLOW}?ref={ref}': {'type': 'file', 'path': WORKFLOW, 'sha': 'f' * 40}
                      for ref in (HEAD, BASE, MERGE, TRUSTED, DEFAULT)})
    api = Mock()
    api.get.side_effect = responses.__getitem__
    api.download.side_effect = {10: gate_zip, 11: security_zip}.__getitem__
    return api, event, responses


class SourceTests(unittest.TestCase):
    def test_confirmed_source_prepares_safe_message(self):
        api, event, _ = fixture()
        text = collect_message(api, event, REPOSITORY, DEFAULT, TRUSTED)
        self.assertIn('Responsable en GitHub: pr-author', text)
        self.assertIn('Sin categoría 1', text)
        self.assertIn('actions/runs/123/attempts/2', text)

    def test_rejects_changed_workflow_or_updated_pr(self):
        for target, field, value in [(f'contents/{WORKFLOW}?ref={HEAD}', 'sha', '5' * 40),
                                     ('pulls/6', 'merge_commit_sha', '5' * 40),
                                     ('git/ref/heads/ci-trusted', 'object', {'sha': '5' * 40})]:
            with self.subTest(target=target):
                api, event, responses = fixture()
                responses[target][field] = value
                with self.assertRaises(ControlError):
                    collect_message(api, event, REPOSITORY, DEFAULT, TRUSTED)

    def test_artifact_digest_mismatch_rejects_download(self):
        api, event, _ = fixture()
        api.download.side_effect = lambda _: b'tampered zip'
        with self.assertRaises(ControlError):
            collect_message(api, event, REPOSITORY, DEFAULT, TRUSTED)

    def test_missing_security_artifact_stops_before_sending(self):
        api, event, responses = fixture()
        responses['actions/runs/123/artifacts?name=dss-security-2&per_page=2'] = {'total_count': 0, 'artifacts': []}
        with self.assertRaisesRegex(ControlError, 'Artefacto ausente'):
            collect_message(api, event, REPOSITORY, DEFAULT, TRUSTED)
        api.download.assert_called_once_with(10)

    def test_test_failure_without_security_failure_is_not_notified(self):
        api, event, responses = fixture()
        responses['actions/runs/123/attempts/2/jobs?per_page=100']['jobs'][1]['conclusion'] = 'success'
        self.assertIsNone(collect_message(api, event, REPOSITORY, DEFAULT, TRUSTED))
        api.download.assert_not_called()

    def test_zip_rejects_unexpected_names_and_expansion(self):
        unknown = pack({'fixture.txt': b'fixture'})
        with self.assertRaises(ControlError):
            archive_files(unknown, hashlib.sha256(unknown).hexdigest(), {'gate.json'})
        large = pack({'gate.json': b'x' * 17})
        with patch('telegram_github.MAX_EXPANDED', 16), self.assertRaises(ControlError):
            archive_files(large, hashlib.sha256(large).hexdigest(), {'gate.json'})

    def test_http_transport_closes_connection_with_standard_interface(self):
        with patch('telegram_github.HTTPSConnection', autospec=True) as https:
            connection = https.return_value
            response = connection.getresponse.return_value
            response.status = 200
            response.getheader.return_value = None
            response.read.return_value = b'{}'
            self.assertEqual(GitHub(REPOSITORY, 'fixture-token').get('actions/workflows/11'), {})
        https.assert_called_once_with('api.github.com', timeout=10)
        connection.close.assert_called_once_with()

    def test_download_never_sends_authorization_to_storage(self):
        location = 'https://fixture.blob.core.windows.net/archive?signature=fixture'
        with patch('telegram_github.bounded_http', side_effect=[(302, location, b''), (200, None, b'archive')]) as http:
            self.assertEqual(GitHub(REPOSITORY, 'fixture-token').download(11), b'archive')
            self.assertIn('Authorization', http.call_args_list[0].args[2])
            self.assertEqual(http.call_args_list[1].args[:3],
                             ('fixture.blob.core.windows.net', '/archive?signature=fixture', {}))
        with patch('telegram_github.bounded_http', return_value=(302, 'https://example.invalid/fixture', b'')) as http:
            with self.assertRaises(ControlError):
                GitHub(REPOSITORY, 'fixture-token').download(11)
            http.assert_called_once()
