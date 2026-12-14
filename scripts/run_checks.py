"""Run the DSS build and test controls in a new disposable Compose project."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import secrets
from shutil import copyfile
import tempfile
from time import monotonic
from uuid import uuid4

from check_reports import Check, CheckRun


ROOT = Path(__file__).resolve().parents[1]
STAGES = ('dev', 'test', 'main')
SERVICE_BUILDS = ('auth-ms', 'stego-ms', 'audit-service', 'audit-migrate',
                  'auth-tests', 'stego-tests', 'audit-tests')
ISOLATED_PREFIXES = ('COMPOSE_', 'AUTH_', 'STEGO_', 'AUDIT_', 'JWT_', 'DSS_TEST_')
STEGO_SYNTAX = """const fs = require('node:fs');
const { execFileSync } = require('node:child_process');
for (const file of fs.readdirSync('src', { recursive: true })) {
  if (file.endsWith('.js')) execFileSync(process.execPath, ['--check', 'src/' + file], { stdio: 'inherit' });
}"""


def utc_now():
    return datetime.now(timezone.utc)


def prepare_environment(directory: Path, project: str) -> dict:
    env = {
        key: value for key, value in os.environ.items()
        if not key.upper().startswith(ISOLATED_PREFIXES) and key.upper() != 'GATEWAY_PORT'
    }
    env.update(
        COMPOSE_PROJECT_NAME=project,
        JWT_PRIVATE_KEY_FILE=(directory / '.local-keys/jwt_private.pem').as_posix(),
        JWT_PUBLIC_KEY_FILE=(directory / '.local-keys/jwt_public.pem').as_posix(),
        DSS_TEST_ENV_FILE=(directory / '.env').as_posix(),
        DSS_TEST_PROJECT=project,
        DSS_TEST_ADMIN='checkadmin',
        DSS_TEST_USER='checkclient',
        DSS_TEST_PASSWORD=secrets.token_hex(32),
        DSS_TEST_OUTAGE='1',
    )
    return env


def set_gateway_address(log: Path, env: dict):
    match = re.search(r'^127\.0\.0\.1:(\d+)\s*$', log.read_text(encoding='utf-8'), re.MULTILINE)
    if not match:
        raise ValueError('Compose did not publish a loopback gateway port')
    env['DSS_TEST_GATEWAY'] = f'http://127.0.0.1:{match[1]}'


def verify_topology(log: Path):
    raw = log.read_text(encoding='utf-8').strip()
    rows = json.loads(raw) if raw.startswith('[') else [
        json.loads(line) for line in raw.splitlines() if line.startswith('{')
    ]
    required = {'auth-ms', 'auth-db', 'stego-ms', 'stego-db', 'audit-service', 'audit-db', 'api-gateway'}
    services = {row['Service']: row for row in rows}
    if not required.issubset(services):
        raise ValueError('Missing one or more stack services')
    for name in required:
        service = services[name]
        if service.get('State') != 'running' or service.get('Health') != 'healthy':
            raise ValueError(f'{name} is not healthy')
        listeners = [port for port in service.get('Publishers') or [] if port.get('PublishedPort')]
        if name == 'api-gateway':
            if len(listeners) != 1 or listeners[0]['URL'] != '127.0.0.1':
                raise ValueError('Gateway must publish exactly one loopback port')
        elif listeners:
            raise ValueError(f'{name} unexpectedly publishes a port')
    migration = services.get('audit-migrate', {})
    if migration.get('State') != 'exited' or migration.get('ExitCode') != 0:
        raise ValueError('AUDIT migration did not exit successfully')


def planned_checks(stage: str, compose: tuple, output: Path, env: dict, fixture: Path):
    def container(service, *command):
        return (*compose, 'run', '--rm', '--no-deps', '-T', service, *command)

    def suite(name, service, command, minimum, format_name='junit'):
        extension = 'json' if format_name == 'jest' else 'xml'
        report = output / f'{name}.{extension}'
        # Mount a dedicated artifact directory. No source or development volumes are writable here.
        return Check(name, 'tests', (
            *compose, 'run', '--rm', '--no-deps', '-T',
            '--volume', f'{output.as_posix()}:/reports', service, *command(f'/reports/{report.name}'),
        ), report, format_name, minimum)

    def pytest(name, *selection, minimum):
        return suite(name, 'audit-tests', lambda report: (
            'python', '-m', 'pytest', '-q', *selection, f'--junitxml={report}',
        ), minimum)

    def jest(name, npm_script, minimum):
        return suite(name, 'stego-tests', lambda report: (
            'npm', 'run', npm_script, '--', '--runInBand', '--json', f'--outputFile={report}',
        ), minimum, 'jest')

    def vitest(name, npm_script):
        return suite(name, 'auth-tests', lambda report: (
            'npm', 'run', npm_script, '--', '--reporter=default', '--reporter=junit', f'--outputFile={report}',
        ), 1)

    services = ('auth-db', 'stego-db', 'audit-service') if stage == 'dev' else ()
    steps = [
        Check('build-images', 'build', (*compose, 'build', *SERVICE_BUILDS), timeout=1200),
        Check('start-services', 'infrastructure', (
            *compose, 'up', '-d', '--no-build', '--wait', '--wait-timeout', '150', *services,
        ), timeout=200),
        Check('auth-dependencies-and-build', 'build', container(
            'auth-tests', 'sh', '-ec', 'npm ls --depth=0 && npm run build',
        )),
        Check('stego-dependencies-and-syntax', 'build', container(
            'stego-tests', 'sh', '-ec', 'npm ls --depth=0 && node -e "$1"', 'sh', STEGO_SYNTAX,
        )),
        Check('audit-dependencies-and-syntax', 'build', container(
            'audit-service', 'sh', '-ec',
            'python -m pip check && PYTHONPYCACHEPREFIX=/tmp/dss-pycache python -m compileall -q audit_service alembic',
        )),
        vitest('auth-unit', 'test'),
        vitest('auth-postgres-smoke', 'test:e2e'),
        jest('stego-unit', 'test:unit', 156),
        jest('stego-integration', 'test:integration', 23),
        Check('stego-migrations', 'infrastructure', container('stego-tests', 'npm', 'run', 'db:migrate')),
        jest('stego-postgres', 'test:db', 9),
        pytest('audit-unit', 'tests/test_validation.py', minimum=20),
        pytest('audit-postgres', '-m', 'postgres', minimum=8),
    ]
    if stage in ('test', 'main'):
        stack_report = output / 'stack-e2e.xml'
        fixture_input = (
            f'process.env.DSS_TEST_PASSWORD = {json.dumps(env["DSS_TEST_PASSWORD"])};\n'
            + fixture.read_text(encoding='utf-8')
        )
        steps.extend((
            pytest('audit-api', 'tests/test_api.py', minimum=16),
            Check('gateway-address', 'infrastructure', (*compose, 'port', 'api-gateway', '8080'),
                  verify=lambda log: set_gateway_address(log, env)),
            Check('seed-fixtures', 'infrastructure',
                  (*compose, 'exec', '-T', 'auth-ms', 'node', '--input-type=module', '-'),
                  input_text=fixture_input),
            Check('stack-e2e', 'tests', (
                'node', '--test', '--test-reporter=junit', f'--test-reporter-destination={stack_report}',
                'scripts/test-stack.js',
            ), stack_report, minimum=10, timeout=240),
        ))
    if stage == 'main':
        steps.extend((
            jest('stego-security', 'test:security', 13),
            Check('nginx-configuration', 'infrastructure', (*compose, 'exec', '-T', 'api-gateway', 'nginx', '-t')),
            Check('wait-after-recovery', 'infrastructure', (
                *compose, 'up', '-d', '--no-build', '--wait', '--wait-timeout', '150',
            ), timeout=200),
            Check('final-topology', 'infrastructure', (*compose, 'ps', '-a', '--format', 'json'),
                  verify=verify_topology),
        ))
    return steps


def save_summary(output: Path, stage: str, project: str, started, elapsed, run: CheckRun, env: dict):
    totals = Counter(passed=0, failed=0, skipped=0, errors=0)
    for result in run.results:
        if 'tests' in result:
            totals.update({key: result['tests'][key] for key in totals})
    summary = {
        'profile': stage, 'started_at': started.isoformat(), 'finished_at': utc_now().isoformat(),
        'duration_seconds': round(elapsed, 3), 'compose_project': project,
        'gateway': env.get('DSS_TEST_GATEWAY'),
        'result': 'passed' if run.exit_code == 0 else 'failed', 'exit_code': run.exit_code,
        'tests': dict(totals),
        'suites': [result for result in run.results if result['kind'] == 'tests'],
        'omitted_suites': [result['id'] for result in run.results
                           if result['kind'] == 'tests' and result['status'] == 'not_run'],
        'infrastructure_errors': [result['id'] for result in run.results if result.get('infrastructure_error')],
        'controls': run.results,
    }
    (output / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')


def run_profile(stage: str, port: int, output_root: Path):
    stamp = utc_now()
    started = monotonic()
    suffix = uuid4().hex[:12]
    project = f'dss-check-{stage}-{suffix}'
    output = output_root.resolve() / f'{stamp:%Y%m%dT%H%M%SZ}-{stage}-{suffix}'
    output.mkdir(parents=True, exist_ok=False)
    # Pytest runs under a non-root container UID. Only a temporary mount is writable by that UID.
    with tempfile.TemporaryDirectory(prefix=f'{project}-') as temporary:
        directory = Path(temporary)
        artifacts = directory / 'reports'
        artifacts.mkdir(mode=0o777)
        artifacts.chmod(0o777)
        env = prepare_environment(directory, project)
        compose = (
            'docker', 'compose', '--project-name', project, '--env-file', env['DSS_TEST_ENV_FILE'],
            '-f', 'docker-compose.yml', '-f', 'docker-compose.test.yml',
        )
        run = CheckRun(output, cwd=ROOT, env=env)
        steps = planned_checks(stage, compose, artifacts, env, ROOT / 'scripts/seed-checks.mjs')
        run.execute_all((
            Check('docker-daemon', 'infrastructure', ('docker', 'info', '--format', '{{.ServerVersion}}'), timeout=30),
            Check('temporary-credentials', 'infrastructure', (
                'node', 'scripts/init-compose-env.js', '--directory', directory.as_posix(), str(port),
            ), verify=lambda _: Path(env['JWT_PRIVATE_KEY_FILE']).chmod(0o644)),
            Check('compose-configuration', 'infrastructure', (*compose, 'config', '--quiet')),
        ))
        cleanup_needed = run.exit_code == 0
        try:
            run.execute_all(steps)
        finally:
            if cleanup_needed:
                run.execute(Check('cleanup', 'infrastructure', (
                    *compose, '--profile', 'test', 'down', '--volumes', '--remove-orphans', '--rmi', 'local',
                ), timeout=180))
            for report in artifacts.iterdir():
                if report.is_file():
                    copyfile(report, output / report.name)
            save_summary(output, stage, project, stamp, monotonic() - started, run, env)
            print(f'Report: {output / "summary.json"}', flush=True)
    return run.exit_code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', choices=STAGES, required=True)
    parser.add_argument('--gateway-port', type=int, default=0, help='Loopback port (0 allocates a free port)')
    parser.add_argument('--output-dir', type=Path, default=ROOT / '.dss-reports')
    args = parser.parse_args()
    if not 0 <= args.gateway_port <= 65535:
        parser.error('--gateway-port must be in 0..65535')
    return run_profile(args.stage, args.gateway_port, args.output_dir)


if __name__ == '__main__':
    raise SystemExit(main())
