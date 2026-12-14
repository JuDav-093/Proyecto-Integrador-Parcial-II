"""Invoke the existing DSS executor and verify its profile and evidence."""

from collections import Counter
import os
from pathlib import Path
import re
import subprocess
import sys

from control import integrated_commit, output, read_json, require, verify_trusted_controls, write_json
from evidence import child_environment, stage_test_file


DEV_SUITES = {'auth-unit.xml': 1, 'auth-postgres-smoke.xml': 1, 'stego-unit.json': 156,
              'stego-integration.json': 23, 'stego-postgres.json': 9, 'audit-unit.xml': 20,
              'audit-postgres.xml': 8}
TEST_SUITES = {'audit-api.xml': 16, 'stack-e2e.xml': 10}
MAIN_SUITES = {'stego-security.json': 13}
DEV_CONTROLS = {'docker-daemon', 'temporary-credentials', 'compose-configuration', 'build-images',
                'start-services', 'auth-dependencies-and-build', 'stego-dependencies-and-syntax',
                'audit-dependencies-and-syntax', 'stego-migrations', 'cleanup'}
TEST_CONTROLS = {'gateway-address', 'seed-fixtures'}
MAIN_CONTROLS = {'nginx-configuration', 'wait-after-recovery', 'final-topology'}
EXIT_RESULTS = {0: 'passed', 1: 'failed', 2: 'infrastructure-error'}


def profile(stage):
    suites, controls = DEV_SUITES.copy(), DEV_CONTROLS.copy()
    if stage in ('test', 'main'):
        suites.update(TEST_SUITES)
        controls.update(TEST_CONTROLS)
    if stage == 'main':
        suites.update(MAIN_SUITES)
        controls.update(MAIN_CONTROLS)
    return suites, controls | {Path(name).stem for name in suites}


def validate_summary(directory, stage, trusted_reader):
    summary = read_json(directory / 'summary.json')
    require(summary['profile'] == stage and summary['result'] == 'passed'
            and type(summary['exit_code']) is int and summary['exit_code'] == 0,
            'El summary.json no confirma el perfil y resultado requeridos')
    require(summary['omitted_suites'] == [] and summary['infrastructure_errors'] == [],
            'El summary.json indica suites omitidas o errores de infraestructura')
    suites, controls = profile(stage)
    rows = summary['controls']
    require(Counter(row['id'] for row in rows) == Counter(controls), 'Faltan o sobran controles del perfil')
    for row in rows:
        require(row['status'] == 'passed' and type(row['command_exit_code']) is int
                and row['command_exit_code'] == 0 and row['log'] == f'{row["id"]}.log'
                and (directory / row['log']).is_file(), 'Control obligatorio o log ausente')
    suite_rows = [row for row in rows if row['kind'] == 'tests']
    require(summary['suites'] == suite_rows and Counter(row['report'] for row in suite_rows) == Counter(suites.keys()),
            'Informes de suites ausentes, duplicados o incoherentes')
    total = Counter(passed=0, failed=0, skipped=0, errors=0)
    for row in suite_rows:
        report = row['report']
        require(row['id'] == Path(report).stem, 'El reporte pertenece a otra suite')
        stats = trusted_reader(directory / report, 'jest' if report.endswith('.json') else 'junit')
        require(stats['passed'] >= suites[report] and not (stats['failed'] or stats['skipped'] or stats['errors'])
                and stats == row['tests'], f'Reporte de suite inválido: {report}')
        if report.endswith('.json'):
            jest = read_json(directory / report)
            assertions = Counter(test['status'] for file in jest['testResults'] for test in file['assertionResults'])
            require(jest['success'] is True and assertions == Counter(passed=stats['passed']),
                    f'Los casos de Jest no respaldan el total informado: {report}')
        total.update({key: stats[key] for key in total})
    require(summary['tests'] == dict(total), 'Los totales de las suites no coinciden con el resumen')
    return total['passed']


def preflight(candidate, env):
    required = ('docker-compose.yml', 'docker-compose.test.yml', '.env.example', 'scripts/run_checks.py',
                'ms-users-nestjs/package-lock.json', 'stego-ms/package-lock.json',
                'audit-ms/requirements.txt', 'audit-ms/requirements-test.txt')
    require(all((candidate / name).is_file() for name in required), 'Faltan archivos del ejecutor o lockfiles')
    require(not (candidate / '.env').exists(), 'El checkout contiene un .env')
    require(sys.version_info >= (3, 11), 'Python host incompatible')
    for command in (('docker', 'info', '--format', '{{.ServerVersion}}'),
                    ('docker', 'compose', 'version'), ('docker', 'compose', 'up', '--help'),
                    ('node', '--version')):
        result = subprocess.run(command, capture_output=True, text=True, check=False, env=env, timeout=30)
        require(result.returncode == 0, f'Preflight falló: {" ".join(command[:3])}')
        if command[0] == 'node':
            require(re.match(r'v(?:2[2-9]|[3-9][0-9])\.', result.stdout), 'Node.js host incompatible')
        if command[-1] == '--help':
            require('--wait' in result.stdout, 'Docker Compose no admite up --wait')


def collect(raw, artifacts, stage):
    suites, controls = profile(stage)
    directories = list(raw.iterdir())
    if not directories:
        return
    require(len(directories) == 1 and directories[0].is_dir() and not directories[0].is_symlink(),
            'El ejecutor debe generar un solo directorio de reportes regular')
    for name in sorted({'summary.json', *suites, *(f'{item}.log' for item in controls)}):
        source = directories[0] / name
        if source.exists() or source.is_symlink():
            stage_test_file(source, artifacts / name)


def run_tests(candidate, trusted, work, artifacts, pr):
    merge = os.environ['GITHUB_SHA']
    report = {'profile': pr.stage, 'integration_sha': merge, 'base_sha': pr.base.commit,
              'head_sha': pr.head.commit, 'run_id': os.environ['GITHUB_RUN_ID'],
              'status': 'infrastructure-error', 'exit_code': None}
    artifacts.mkdir(parents=True, exist_ok=True)
    raw = work / 'reports'
    raw.mkdir(parents=True)
    runner_log = work / 'run-checks.log'
    try:
        integrated_commit(candidate, pr, merge)
        verify_trusted_controls(candidate, trusted, merge)
        env = child_environment(work / 'home')
        preflight(candidate, env)
        with runner_log.open('wb') as log:
            result = subprocess.run([sys.executable, 'scripts/run_checks.py', '--stage', pr.stage,
                                     '--output-dir', str(raw)], cwd=candidate, env=env,
                                    stdout=log, stderr=subprocess.STDOUT, check=False)
        report.update(exit_code=result.returncode, status=EXIT_RESULTS.get(result.returncode, 'unexpected-exit'))
        collect(raw, artifacts, pr.stage)
        require(result.returncode == 0, f'El ejecutor devolvió {result.returncode} ({report["status"]})')
        sys.path.insert(0, str(trusted / 'scripts'))
        from check_reports import read_suite

        report['passed'] = validate_summary(artifacts, pr.stage, read_suite)
        output(verified='true', integration_sha=merge, profile=pr.stage, passed=report['passed'])
    except Exception as error:
        report['reason'] = str(error)
        if report['status'] == 'passed':
            report['status'] = 'invalid-evidence'
        raise
    finally:
        write_json(artifacts / 'test-execution.json', report)
        output(status=report['status'])
        if runner_log.exists():
            stage_test_file(runner_log, artifacts / runner_log.name)
