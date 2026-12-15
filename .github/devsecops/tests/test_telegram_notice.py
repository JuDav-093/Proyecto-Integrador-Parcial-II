from base64 import b64encode
from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from control import Branch, ControlError, PullRequest, gate_reasons
from telegram_notice import Context, MAX_MESSAGE, message_for, post_telegram, read_report, send_message
from telegram_workflow import deliver


TOKEN = '123456:synthetic_token_for_tests_only'
CHAT = '-1001234567890'
ROOT = Path(__file__).resolve().parents[3]
REAL_REPORT = ROOT / '.dss-reports/vulnminer-210-dss/review/full/analisis-ci.json'


def local_context():
    pr = PullRequest(9, Branch('feature/local-review', 'a' * 40, 42),
                     Branch('dev', '23ec137e96992c6bdccb150f60cf78d6cea52417', 42))
    return Context('DSS/local-verification', 'local-verification', 'local-verification', pr,
                   '829c6f780a07512392bb930c8216abbaf1fb681f', 123, 1)


class ReportTests(unittest.TestCase):
    def real_report(self):
        if not REAL_REPORT.is_file():
            self.skipTest('El reporte real local de DSS se conserva fuera de Git')
        return read_report(REAL_REPORT)

    def test_message_uses_authentic_dss_findings(self):
        # Adapt only the run label in memory. The findings and report on disk stay unchanged.
        report = self.real_report()
        report['metadata']['run_id'] = '123'
        report['metadata']['mode'] = 'incremental'
        text = message_for(local_context(), [('merge', report)])
        for expected in ('DSS/local-verification', 'local-verification', '829c6f780a07512392bb930c8216abbaf1fb681f',
                         '#9', 'feature/local-review', 'dev', 'AUTH', 'STEGO', 'AUDIT', '673', '91',
                         'A05:2025', 'Alta', 'Sin categoría', 'https://github.com/DSS/local-verification/actions/runs/123/attempts/1'):
            self.assertIn(expected, text)
        self.assertIn('potenciales', text)
        self.assertIn('requieren revisión humana', text)
        self.assertLessEqual(len(text.encode('utf-16-le')) // 2, MAX_MESSAGE)

    def test_sensitive_fields_and_unknown_service_names_are_not_forwarded(self):
        report = self.real_report()
        report['metadata'].update(run_id='123', mode='incremental')
        finding = report['findings'][0]
        sensitive = 'ghp_EXAMPLE_MUST_NOT_APPEAR_123456789'
        for field in ('description', 'evidence', 'code_snippet', 'file', 'recommendation', 'service'):
            finding[field] = sensitive
        text = message_for(local_context(), [('merge', report)])
        self.assertNotIn(sensitive, text)
        self.assertNotIn('analysisRepository.js', text)

    def test_rejects_non_blocking_or_inconsistent_report(self):
        report = self.real_report()
        report['metadata'].update(run_id='123', mode='incremental')
        report['summary']['findings_blocking'] += 1
        with self.assertRaises(ControlError):
            message_for(local_context(), [('merge', report)])

    def test_rejects_missing_and_malformed_report_files(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'analisis-ci.json'
            with self.assertRaises(OSError):
                read_report(path)
            for content in (b'{', b'{"result": {}, "result": {}}', b'{"summary": NaN}'):
                path.write_bytes(content)
                with self.subTest(content=content), self.assertRaises(ControlError):
                    read_report(path)


class DeliveryTests(unittest.TestCase):
    def test_http_transport_sends_plain_text_to_fixed_host(self):
        with patch('telegram_notice.HTTPSConnection', autospec=True) as https:
            connection = https.return_value
            response = connection.getresponse.return_value
            response.status = 200
            response.read.return_value = b'{}'
            self.assertEqual(post_telegram(TOKEN, CHAT, 'Aviso de prueba'), (200, b'{}'))
        https.assert_called_once_with('api.telegram.org', timeout=8)
        connection.close.assert_called_once_with()
        method, path, body, headers = connection.request.call_args.args
        self.assertEqual((method, path, headers),
                         ('POST', f'/bot{TOKEN}/sendMessage', {'Content-Type': 'application/json'}))
        self.assertEqual(json.loads(body), {'chat_id': int(CHAT), 'text': 'Aviso de prueba',
                                           'link_preview_options': {'is_disabled': True}})

    def test_success_uses_mock_http_only(self):
        http = Mock(return_value=(200, b'{"ok":true,"result":{"message_id":42}}'))
        result = send_message('Alerta de prueba', TOKEN, CHAT, request=http)
        self.assertEqual(result, {'status': 'sent', 'attempts': 1, 'message_id': 42})
        http.assert_called_once_with(TOKEN, CHAT, 'Alerta de prueba')

    def test_missing_credentials_and_overlong_messages_never_use_network(self):
        http = Mock()
        self.assertEqual(send_message('Prueba', '', CHAT, request=http)['status'], 'missing_credentials')
        self.assertEqual(send_message('Prueba', TOKEN, '', request=http)['status'], 'missing_credentials')
        self.assertEqual(send_message('🚨' * MAX_MESSAGE, TOKEN, CHAT, request=http)['status'], 'message_too_long')
        http.assert_not_called()

    def test_http_error_and_invalid_response_do_not_leak_body(self):
        for status, body, expected in [(401, TOKEN.encode(), 'http_error'),
                                       (200, b'not json', 'invalid_response'),
                                       (200, b'{"ok":true,"result":{}}', 'invalid_response')]:
            with self.subTest(status=status, body=body):
                result = send_message('Prueba', TOKEN, CHAT, request=Mock(return_value=(status, body)))
                self.assertEqual(result['status'], expected)
                self.assertNotIn(TOKEN, json.dumps(result))

    def test_timeout_does_not_retry_or_change_gate(self):
        inputs = {'security': {'result': 'failure'}}
        before = gate_reasons(inputs)
        http = Mock(side_effect=TimeoutError(TOKEN))
        result = send_message('Prueba', TOKEN, CHAT, request=http)
        self.assertEqual(result, {'status': 'timeout', 'attempts': 1})
        self.assertEqual(http.call_count, 1)
        self.assertIn('security: estado failure', before)
        self.assertEqual(gate_reasons(inputs), before)

    def test_rate_limit_retries_are_bounded(self):
        http = Mock(return_value=(429, b'{"ok":false,"parameters":{"retry_after":1}}'))
        wait = Mock()
        result = send_message('Prueba', TOKEN, CHAT, request=http, wait=wait)
        self.assertEqual(result, {'status': 'http_error', 'attempts': 3, 'http_status': 429})
        self.assertEqual(wait.call_count, 2)

    def test_workflow_records_delivery_failure_without_touching_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            gate = root / 'gate.json'
            gate.write_text('{"result":"rejected"}', encoding='utf-8')
            summary = root / 'summary.md'
            notice = b64encode('DSS · Integración bloqueada\nMensaje de prueba'.encode()).decode()
            env = {'RUNNER_TEMP': directory, 'GITHUB_STEP_SUMMARY': str(summary), 'DSS_TELEGRAM_NOTICE': notice,
                   'TELEGRAM_BOT_TOKEN': TOKEN, 'TELEGRAM_CHAT_ID': CHAT}
            failure = {'status': 'http_error', 'attempts': 1, 'http_status': 403}
            with patch.dict(os.environ, env, clear=True), redirect_stdout(StringIO()) as log, \
                    patch('telegram_workflow.send_message', return_value=failure) as sender:
                self.assertEqual(deliver(), 1)
            sender.assert_called_once()
            result = (root / 'dss-telegram-delivery.json').read_text(encoding='utf-8')
            self.assertEqual(json.loads(result), failure)
            self.assertEqual(gate.read_text(encoding='utf-8'), '{"result":"rejected"}')
            public = result + summary.read_text(encoding='utf-8') + log.getvalue()
            for private in (TOKEN, CHAT, 'Mensaje de prueba'):
                self.assertNotIn(private, public)
