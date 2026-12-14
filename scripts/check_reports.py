"""Capture framework reports and enforce required test execution."""

from collections import Counter
from dataclasses import dataclass
import json
from pathlib import Path
import subprocess
from time import monotonic
from typing import Callable
import xml.etree.ElementTree as ET


def read_suite(path: Path, format_name: str) -> dict:
    if format_name == 'jest':
        report = json.loads(path.read_text(encoding='utf-8'))
        return {
            'passed': report['numPassedTests'],
            'failed': report['numFailedTests'],
            'skipped': report['numPendingTests'] + report.get('numTodoTests', 0),
            'errors': report['numRuntimeErrorTestSuites'],
            'failed_cases': [
                test['fullName'] for file in report['testResults']
                for test in file['assertionResults'] if test['status'] == 'failed'
            ],
        }

    root = ET.parse(path).getroot()
    if root.tag not in ('testsuite', 'testsuites'):
        raise ValueError('Unexpected JUnit root')
    counts = Counter()
    failed = []
    for case in root.iter('testcase'):
        if case.find('skipped') is not None:
            counts['skipped'] += 1
        elif case.find('failure') is not None or case.find('error') is not None:
            counts['failed'] += 1
            name = case.attrib.get('name', 'unknown test')
            classname = case.attrib.get('classname')
            failed.append(f'{classname}::{name}' if classname else name)
        else:
            counts['passed'] += 1
    return {'passed': counts['passed'], 'failed': counts['failed'], 'skipped': counts['skipped'],
            'errors': 0, 'failed_cases': failed}


@dataclass(frozen=True)
class Check:
    name: str
    kind: str
    command: tuple[str, ...]
    report: Path | None = None
    format_name: str = 'junit'
    minimum: int = 0
    timeout: int = 180
    input_text: str | None = None
    verify: Callable[[Path], None] | None = None


class CheckRun:
    def __init__(self, output: Path, *, cwd=None, env=None):
        self.output = output
        self.cwd = cwd
        self.env = env
        self.results = []
        self.exit_code = 0

    def execute_all(self, checks):
        for check in checks:
            if self.exit_code:
                self.results.append({'id': check.name, 'kind': check.kind, 'status': 'not_run',
                                     'duration_seconds': 0, 'reason': 'Previous mandatory check failed'})
            else:
                self.execute(check)

    def execute(self, check: Check) -> bool:
        started = monotonic()
        log = self.output / f'{check.name}.log'
        result = {'id': check.name, 'kind': check.kind, 'status': 'failed', 'log': log.name}
        self.results.append(result)
        print(f'[{check.name}]', flush=True)
        issue = None
        try:
            with log.open('wb') as output:
                process = subprocess.run(
                    check.command, cwd=self.cwd, env=self.env,
                    input=check.input_text.encode('utf-8') if check.input_text is not None else None,
                    stdin=subprocess.DEVNULL if check.input_text is None else None,
                    stdout=output, stderr=subprocess.STDOUT, timeout=check.timeout, check=False,
                )
            result['command_exit_code'] = process.returncode
            if process.returncode != 0:
                issue = f'Command exited with {process.returncode}'
            if check.report is not None:
                try:
                    stats = read_suite(check.report, check.format_name)
                    result['tests'] = stats
                    result['report'] = check.report.name
                    if stats['failed'] or stats['skipped'] or stats['errors']:
                        issue = issue or 'Framework reported failures, errors or omitted tests'
                    if stats['passed'] < check.minimum:
                        issue = issue or f'Expected at least {check.minimum} passing tests'
                except (OSError, ValueError, KeyError, TypeError, ET.ParseError) as error:
                    issue = f'{issue}; report missing or invalid: {error}' if issue else f'Report missing or invalid: {error}'
            if issue is None and check.verify is not None:
                check.verify(log)
        except (OSError, subprocess.TimeoutExpired, ValueError, RuntimeError) as error:
            issue = str(error)
        except KeyboardInterrupt:
            issue = 'Interrupted'
        finally:
            result['duration_seconds'] = round(monotonic() - started, 3)

        if issue:
            result['reason'] = issue
            infrastructure = check.kind == 'infrastructure' or result.get('command_exit_code') == 125
            if infrastructure:
                result['infrastructure_error'] = True
            self.exit_code = self.exit_code or (2 if infrastructure else 1)
            print(f'  failed: {issue} (see {log})', flush=True)
        else:
            result['status'] = 'passed'
            print(f"  passed in {result['duration_seconds']:.2f}s", flush=True)
        return issue is None
