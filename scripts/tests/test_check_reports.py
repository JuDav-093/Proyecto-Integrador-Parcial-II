import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from check_reports import Check, CheckRun, read_suite


class CheckReportTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.output = Path(temporary.name)

    def junit(self, body):
        report = self.output / 'suite.xml'
        report.write_text(f'<testsuites><testsuite>{body}</testsuite></testsuites>', encoding='utf-8')
        return report

    def test_junit_counts_case_outcomes_and_identifies_failures(self):
        report = self.junit(
            '<testcase name="valid"/><testcase name="bad"><failure/></testcase>'
            '<testcase name="fixture"><error/></testcase><testcase name="later"><skipped/></testcase>'
        )
        stats = read_suite(report, 'junit')
        self.assertEqual((stats['passed'], stats['failed'], stats['skipped']), (1, 2, 1))
        self.assertEqual(stats['failed_cases'], ['bad', 'fixture'])

    def test_jest_counts_todo_and_declares_runtime_errors(self):
        report = self.output / 'jest.json'
        report.write_text(
            '{"numTotalTests":3,"numPassedTests":1,"numFailedTests":1,"numPendingTests":0,'
            '"numTodoTests":1,"numRuntimeErrorTestSuites":1,"testResults":[{"assertionResults":'
            '[{"fullName":"valid","status":"passed"},{"fullName":"bad","status":"failed"},'
            '{"fullName":"later","status":"todo"}]}]}', encoding='utf-8',
        )
        stats = read_suite(report, 'jest')
        self.assertEqual((stats['passed'], stats['failed'], stats['skipped']), (1, 1, 1))
        self.assertEqual(stats['errors'], 1)

    def test_zero_or_skipped_cases_fail_even_when_the_command_exits_zero(self):
        for body in ('', '<testcase name="later"><skipped/></testcase>'):
            with self.subTest(body=body):
                report = self.junit(body)
                run = CheckRun(self.output)
                check = Check('suite', 'tests', (sys.executable, '-c', 'pass'), report, 'junit', 1)
                self.assertFalse(run.execute(check))
                self.assertEqual(run.exit_code, 1)

    def test_controlled_assertion_fails_and_next_suite_is_reported_as_not_run(self):
        report = self.junit('<testcase name="controlled"><failure/></testcase>')
        run = CheckRun(self.output)
        first = Check('failing', 'tests', (sys.executable, '-c', 'assert False'), report, 'junit', 1)
        second = Check('later', 'tests', (sys.executable, '-c', 'pass'),
                       self.output / 'later.xml', 'junit', 1)
        run.execute_all((first, second))
        self.assertEqual(run.exit_code, 1)
        self.assertEqual([result['status'] for result in run.results], ['failed', 'not_run'])
        self.assertEqual(run.results[0]['tests']['failed_cases'], ['controlled'])

    def test_unavailable_infrastructure_has_distinct_exit_code(self):
        run = CheckRun(self.output)
        check = Check('docker', 'infrastructure', (str(self.output / 'missing-docker'),))
        self.assertFalse(run.execute(check))
        self.assertEqual(run.exit_code, 2)
        self.assertEqual(run.results[0]['status'], 'failed')


if __name__ == '__main__':
    unittest.main()
