"""Install the verified VULNMINER release and run its CI entry point."""

import hashlib
import importlib.util
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import venv

from control import checkout_sha, git, integrated_commit, output, read_json, require, sha, tree, write_json
from evidence import PRIVATE_DATA, child_environment, regular_text, stage_test_file


VERSION = '2.1.1'
MODEL_VERSION = '2.0.1'
WHEEL = f'vulnminer-{VERSION}-py3-none-any.whl'
WHEEL_SHA256 = '1ed0628e0f0c813805137f181c54a1f08d93a22a4c73976ccebd1d4aacfe8f35'
POLICY = 'security-policy.yml'
# Política aplicada por DSS: igual a la original, salvo que los hallazgos sin categoría OWASP
# quedan como advertencia pendiente de revisión. Las severidades crítica y alta siguen bloqueando.
DSS_POLICY = 'security-policy-dss.yml'
LOCK = 'requirements-ci.lock'
MANIFEST = 'model-manifest.json'
SCHEMA = 'schemas/analisis-ci.schema.json'
DSS_LOCK = 'report-validation.lock'
CONTRACT = 'vulnminer_contract.py'
REPORT = 'analisis-ci.json'
SECTIONS = {'metadata', 'scope', 'files', 'summary', 'findings', 'comparison', 'result'}
EXIT_RESULTS = {0: 'passed', 1: 'blocked', 2: 'execution-error'}


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def verified_hashes(bundle, manifest):
    hashes = {}
    for line in regular_text(bundle / manifest).splitlines():
        match = re.fullmatch(r'([a-f0-9]{64}) [ *]([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)', line)
        require(match, f'Formato inválido en security/{manifest}')
        expected, name = match.groups()
        require(name not in hashes and not {'.', '..'}.intersection(name.split('/')), 'Entrada de integridad inválida')
        path = bundle / name
        require(path.is_file() and path.resolve() == path and digest(path) == expected,
                f'El archivo de confianza falta o su SHA-256 difiere: {name}')
        hashes[name] = expected
    return hashes


def verify_bundle(bundle):
    supplier = verified_hashes(bundle, 'SHA256SUMS')
    consumer = verified_hashes(bundle, 'SHA256SUMS.dss')
    required_supplier = {WHEEL, POLICY, LOCK, MANIFEST, SCHEMA, 'verification.json'}
    required_supplier.update(f'examples/{folder}exit-{code}.json' for folder in ('', 'ubuntu/') for code in range(3))
    require(required_supplier <= supplier.keys(), 'El manifiesto del proveedor no cubre todos los insumos')
    require({'SHA256SUMS', CONTRACT, DSS_LOCK, DSS_POLICY, 'tests/test_vulnminer_contract.py'} <= consumer.keys(),
            'El manifiesto DSS no cubre todos los controles del consumidor')
    require(not (supplier.keys() & consumer.keys()), 'Los manifiestos no pueden redefinir una huella')
    manifest = read_json(bundle / MANIFEST)
    require(supplier[WHEEL] == manifest['software']['sha256'] == WHEEL_SHA256
            and manifest['software']['version'] == VERSION
            and (bundle / WHEEL).stat().st_size == manifest['software']['bytes'] == 141969,
            'La distribución difiere de la versión original autorizada')
    require(supplier[POLICY] == manifest['policy']['sha256']
            and supplier[LOCK] == manifest['runtime']['lock_sha256'], 'El lock o la política difieren del manifiesto')
    return supplier | consumer


def install(bundle, work, env):
    venv_path = work / 'venv'
    venv.EnvBuilder(with_pip=True).create(venv_path)
    python = venv_path / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')
    pip = [str(python), '-I', '-m', 'pip', '--isolated', '--disable-pip-version-check']
    commands = [
        [*pip, 'install', '--no-index', '--no-deps', str(bundle / WHEEL)],
        [*pip, 'install', '--index-url', 'https://pypi.org/simple', '--only-binary=:all:',
         '--require-hashes', '-r', str(bundle / LOCK), '-r', str(bundle / DSS_LOCK)],
        [*pip, 'check'],
        [str(python), '-E', '-s', '-B', '-m', 'unittest', 'discover', '-s', str(bundle / 'tests'), '-v'],
        [str(python), '-I', '-c', 'from importlib.metadata import version; print(version("vulnminer"))'],
    ]
    with (work / 'vulnminer-install.log').open('wb') as log:
        for command in commands[:-1]:
            subprocess.run(command, cwd=bundle, env=env, stdout=log, stderr=subprocess.STDOUT,
                           check=True, timeout=300)
    version = subprocess.check_output(commands[-1], cwd=bundle, env=env, text=True, timeout=30).strip()
    require(version == VERSION, 'La versión instalada de VULNMINER difiere de la esperada')
    return python


def scan_accepted(scan):
    return (type(scan.get('exit_code')) is int and scan['exit_code'] == 0
            and scan.get('report_valid') is True and scan.get('status') == 'passed')


def validate_analysis(source, destination, contract, expected, exit_code):
    content = regular_text(source)
    require(not PRIVATE_DATA.search(content), 'El reporte de seguridad contiene material sensible')
    # Se conserva la salida literal, incluidos los reportes inválidos que no contienen credenciales.
    shutil.copyfile(source, destination)
    data = read_json(destination)
    require(isinstance(data, dict) and SECTIONS.issubset(data), 'Faltan secciones de analisis-ci.json')
    blocking = contract.validate_report(data, expected=expected, exit_code=exit_code)
    require(type(blocking) is int and blocking >= 0, 'Conteo de hallazgos bloqueantes inválido')
    require(exit_code in EXIT_RESULTS and (exit_code == 2 or (blocking > 0) == (exit_code == 1)),
            'El reporte de VULNMINER contradice su código de salida')
    return blocking


def scan(candidate, bundle, raw, artifacts, expected, env):
    raw.mkdir()
    artifacts.mkdir()
    executable = Path(sys.executable).with_name('vulnminer.exe' if os.name == 'nt' else 'vulnminer')
    command = [str(executable), 'ci', str(candidate),
               '--base-sha', expected['base_sha'], '--head-sha', expected['analyzed_sha'],
               '--policy', str(bundle / DSS_POLICY), '--output', str(raw), '--mode', expected['mode'],
               '--repo', expected['repo'], '--pr-number', str(expected['pr_number']),
               '--source-branch', expected['source'], '--target-branch', expected['target'],
               '--actor', expected['actor'], '--run-id', expected['run_id']]
    run = {'requested_sha': expected['analyzed_sha'], 'base_sha': expected['base_sha'],
           'comparison_sha': expected['comparison_sha'], 'mode': expected['mode'], 'report_valid': False}
    try:
        require(checkout_sha(candidate) == expected['analyzed_sha'], 'El checkout no coincide con el SHA analizado')
        expected['head_paths'] = set(tree(candidate, expected['analyzed_sha']))
        require(not any(name.startswith('security/') for name in expected['head_paths']),
                'El checkout evaluado contiene la ruta reservada security/')
        require(not git(candidate, 'status', '--porcelain=v1', '--untracked-files=all'), 'Checkout del escáner sucio')
        ancestors = git(candidate, 'merge-base', '--all', expected['base_sha'], expected['analyzed_sha'])
        require(ancestors.decode('ascii').split() == [expected['comparison_sha']], 'Ancestro Git incoherente')
        spec = importlib.util.spec_from_file_location('dss_vulnminer_contract', bundle / CONTRACT)
        contract = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(contract)
        require(contract.verify_runtime(bundle=bundle, candidate=candidate, expected=expected, env=env) is True,
                'No se confirmó la procedencia de los modelos activos ni la carga de parsers')
        from vulnminer.ci.git import GitRepository

        expected['git_changes'] = [item.to_dict() for item in GitRepository(candidate).changes(
            expected['comparison_sha'], expected['analyzed_sha'])]
        with (raw / 'vulnminer.log').open('wb') as log:
            result = subprocess.run(command, cwd=bundle, env=env, stdout=log, stderr=subprocess.STDOUT,
                                    check=False, timeout=900)
        code = result.returncode
        run.update(exit_code=code, status=EXIT_RESULTS.get(code, 'unexpected-exit'))
        require(checkout_sha(candidate) == expected['analyzed_sha'], 'El escáner cambió el checkout')
        if (raw / REPORT).exists() or code in (0, 1):
            blocking = validate_analysis(raw / REPORT, artifacts / REPORT, contract, expected, code)
            run.update(report_valid=True, blocking=blocking, report_sha256=digest(artifacts / REPORT))
            if code in (0, 1):
                run['analyzed_sha'] = expected['analyzed_sha']
        require(code in EXIT_RESULTS, f'Código inesperado de VULNMINER: {code}')
        require(code != 1 or run['report_valid'], 'VULNMINER bloqueó sin un reporte verificable')
    except Exception as error:
        run.update(status='invalid-evidence' if run.get('exit_code') == 0 else run.get('status', 'execution-error'),
                   reason=str(error))
    finally:
        write_json(artifacts / 'scan-execution.json', run)
        if (raw / 'vulnminer.log').exists():
            stage_test_file(raw / 'vulnminer.log', artifacts / 'vulnminer.log')
    return run


def run_security(candidate, trusted, work, artifacts, pr):
    merge = sha(os.environ['GITHUB_SHA'])
    status = {'profile': pr.stage, 'integration_sha': merge, 'run_id': os.environ['GITHUB_RUN_ID'],
              'run_attempt': os.environ.get('GITHUB_RUN_ATTEMPT'), 'workflow_sha': os.environ.get('GITHUB_WORKFLOW_SHA'),
              'status': 'execution-error', 'scans': {}}
    artifacts.mkdir(parents=True, exist_ok=True)
    work.mkdir(parents=True)
    try:
        common = integrated_commit(candidate, pr, merge)
        trusted_sha = checkout_sha(trusted)
        require(trusted_sha == sha(os.environ['DSS_CI_TRUSTED_SHA']), 'Snapshot de seguridad inválido')
        status['trusted_sha'] = trusted_sha
        bundle = trusted / 'security'
        hashes = verify_bundle(bundle)
        env = child_environment(work / 'home')
        python = install(bundle, work, env)
        status.update(version=VERSION, wheel_sha256=hashes[WHEEL], policy_sha256=hashes[DSS_POLICY])
        expected = {'base_sha': pr.base.commit, 'policy_file': DSS_POLICY, 'policy_sha256': hashes[DSS_POLICY],
                    'bundle_hashes': hashes,
                    'version': VERSION, 'model_version': MODEL_VERSION, 'schema_version': '1.0',
                    'mode': 'incremental' if pr.stage == 'dev' else 'full', 'source': pr.head.ref,
                    'target': pr.base.ref, 'pr_number': pr.number, 'repo': os.environ['GITHUB_REPOSITORY'],
                    'actor': os.environ['GITHUB_ACTOR'], 'run_id': os.environ['GITHUB_RUN_ID']}
        targets = [('merge', merge, pr.base.commit)]
        if pr.stage == 'dev':
            targets.insert(0, ('head', pr.head.commit, common))
        for label, commit, comparison in targets:
            git(candidate, 'switch', '--detach', commit)
            expected.update(analyzed_sha=commit, comparison_sha=comparison)
            spec = work / f'{label}.json'
            write_json(spec, expected)
            command = [str(python), '-E', '-s', '-B', __file__, str(candidate), str(bundle),
                       str(work / label), str(artifacts / label), str(spec)]
            runtime_log = work / f'{label}-runtime.log'
            with runtime_log.open('wb') as log:
                result = subprocess.run(command, cwd=trusted, env=env, stdout=log,
                                        stderr=subprocess.STDOUT, check=False, timeout=960)
            stage_test_file(runtime_log, artifacts / runtime_log.name)
            record = artifacts / label / 'scan-execution.json'
            status['scans'][label] = read_json(record) if result.returncode == 0 else {
                'requested_sha': commit, 'status': 'execution-error', 'report_valid': False,
                'reason': 'Falló la verificación del entorno o la ejecución del escáner',
            }
        scans = status['scans'].values()
        valid = all(scan_accepted(item) for item in scans)
        status['status'] = 'passed' if valid else ', '.join(f'{name}={item["status"]}'
                                                             for name, item in status['scans'].items())
        require(valid, 'Al menos un análisis de VULNMINER bloqueó o carece de un reporte válido')
        output(verified='true', integration_sha=merge, profile=pr.stage)
    except Exception as error:
        status['reason'] = str(error)
        raise
    finally:
        write_json(artifacts / 'security-execution.json', status)
        if (work / 'vulnminer-install.log').exists():
            stage_test_file(work / 'vulnminer-install.log', artifacts / 'vulnminer-install.log')
        verified = {label: item for label, item in status['scans'].items() if item['report_valid']}
        output(status=status['status'], version=status.get('version', ''),
               analyzed_shas=', '.join(f'{label}={item["analyzed_sha"]}' for label, item in verified.items()
                                       if 'analyzed_sha' in item),
               blocking=', '.join(f'{label}={item["blocking"]}' for label, item in verified.items()))


if __name__ == '__main__':
    candidate, bundle, raw, artifacts, spec = map(Path, sys.argv[1:])
    child_env = dict(os.environ, PYTHONSAFEPATH='1')
    scan(candidate, bundle, raw, artifacts, read_json(spec), child_env)
