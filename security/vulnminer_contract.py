"""Validate VULNMINER provenance and its CI report 1.0."""

import ast
from importlib import util
from importlib.metadata import distribution, version
import os
from pathlib import Path
import sys

from jsonschema import Draft202012Validator

from control import read_json, require
from security_control import MANIFEST, POLICY, SCHEMA, digest


BUNDLE = Path(__file__).resolve().parent
STANDARDS = ['owasp2025', 'api2023']
OUTCOMES = (('passed', 'policy_satisfied'), ('blocked', 'policy_violated'), ('error', 'assessment_failed'))


def model_manifest(bundle, expected):
    manifest_path = bundle / MANIFEST
    require(digest(manifest_path) == expected['bundle_hashes'][MANIFEST], 'Huella del manifiesto de modelo inválida')
    manifest = read_json(manifest_path)
    require(manifest['model']['version'] == expected['model_version'], 'Versión de modelo no autorizada')
    return manifest


def verify_runtime(bundle, candidate, expected, env):
    require(not Path.cwd().resolve().is_relative_to(candidate), 'El preflight debe ejecutarse fuera del checkout evaluado')
    require(env.get('PYTHONSAFEPATH') == '1' and not env.get('PYTHONPATH'), 'Entorno Python del analizador inseguro')
    manifest = model_manifest(bundle, expected)
    package = distribution('vulnminer')
    module = util.find_spec('vulnminer')
    origin = Path(package.locate_file('vulnminer/__init__.py')).resolve()
    require(module and module.origin and Path(module.origin).resolve() == origin
            and origin.is_relative_to(Path(sys.prefix).resolve()) and sys.prefix != sys.base_prefix,
            'El módulo VULNMINER no proviene del entorno virtual autorizado')
    require(package.version == expected['version'], 'Versión de VULNMINER instalada incorrecta')
    for name, entry in manifest['model']['resource_files'].items():
        path = origin.parent / 'resources' / name
        require(path.resolve() == path and path.is_file() and path.stat().st_size == entry['bytes']
                and digest(path) == entry['sha256'], f'Recurso de inferencia distinto del autorizado: {name}')
    runtime = manifest['runtime']
    for name, pinned in runtime['dependencies'].items():
        if os.name == 'nt' or name not in runtime['windows_only_dependencies']:
            require(version(name) == pinned, f'Dependencia distinta del lock del proveedor: {name}')

    # Las huellas de los recursos se comprueban antes de importar el cargador Joblib.
    from vulnminer.analyzers.js_analyzer import JavaScriptAnalyzer
    from vulnminer.ml.inference import InferenceEngine, RESOURCE_DIR

    require(RESOURCE_DIR == origin.parent / 'resources', 'El cargador resolvió recursos fuera del paquete verificado')
    metadata = InferenceEngine().metadata
    require(metadata['version'] == expected['model_version']
            and metadata['artifact_sha256'] == manifest['model']['artifacts_sha256']
            and metadata['dataset_sha256'] == manifest['dataset_provenance']['sha256'],
            'La identidad del modelo cargado no coincide con el manifiesto')
    grammar = JavaScriptAnalyzer()
    probes = ((grammar.javascript, b'const x = 1;'), (grammar.typescript, b'const x: number = 1;'),
              (grammar.tsx, b'const x = <div />;'))
    require(all(not parser.parse(probe).root_node.has_error for parser, probe in probes),
            'No se pudieron usar las gramáticas JavaScript, TypeScript y TSX')
    ast.parse('x = 1')
    return True


def verify_metadata(metadata, expected, manifest, policy, exit_code):
    verified = {'vulnminer_version': expected['version'], 'model_version': expected['model_version'],
                'head_sha': expected['analyzed_sha'], 'base_sha': expected['base_sha'],
                'merge_base_sha': expected['comparison_sha'], 'policy': policy.to_dict(),
                'model_artifact_sha256': manifest['model']['artifacts_sha256'],
                'dataset_sha256': manifest['dataset_provenance']['sha256']}
    for field, value in verified.items():
        actual = metadata[field]
        require(actual == value or (exit_code == 2 and actual is None), f'Metadato incoherente: {field}')
    labels = {'mode': 'mode', 'repository': 'repo', 'pr_number': 'pr_number', 'source_branch': 'source',
              'target_branch': 'target', 'actor': 'actor', 'run_id': 'run_id'}
    for field, key in labels.items():
        require(metadata[field] == expected.get(key), f'Metadato de ejecución incoherente: {field}')
    require(metadata['standards'] == STANDARDS, 'Estándares OWASP distintos de los esperados')


def verify_summary(report, blocking):
    files, findings, scope = report['files'], report['findings'], report['scope']
    services = [entry['path'] for entry in scope['identified_components'] if entry['role'] == 'servicio']
    lengths = {'files_modified': 'changes', 'files_analyzed_directly': 'analyzed_directly',
               'files_analyzed_by_context': 'analyzed_by_context', 'files_excluded': 'excluded',
               'files_unsupported': 'unsupported', 'files_deleted': 'deleted'}
    totals = {key: len(files[field]) for key, field in lengths.items()}
    totals.update(microservices_identified=len(services),
                  microservices_analyzed=sum(path in scope['analyzed_component_paths'] for path in services),
                  files_analyzed=len(files['analyzed_directly']) + len(files['analyzed_by_context']),
                  findings_total=len(findings), findings_blocking=blocking, findings_nonblocking=len(findings) - blocking,
                  findings_pending_review=sum(item['verification_status'] == 'Pendiente de revisión' for item in findings),
                  findings_resolved=len(report['comparison']['resolved_findings']),
                  analysis_errors=len(report['result']['errors']))
    require(report['summary'] == totals, 'Los conteos del reporte no coinciden con sus secciones')


def verify_files(report, expected, exit_code):
    if 'git_changes' in expected and (exit_code != 2 or report['metadata']['merge_base_sha'] is not None):
        require(report['files']['changes'] == expected['git_changes'], 'Los cambios reportados difieren del diff Git')
    files = report['files']
    analyzed = set(files['analyzed_directly']) | set(files['analyzed_by_context'])
    require(len(analyzed) == len(files['analyzed_directly']) + len(files['analyzed_by_context']),
            'Hay archivos analizados duplicados')
    if 'head_paths' in expected:
        require(analyzed <= expected['head_paths'], 'Hay archivos analizados fuera del árbol Git indicado')
    require(all(finding['file'] in analyzed for finding in report['findings']),
            'Hay hallazgos de HEAD sin archivo analizado')


def validate_report(report, expected, exit_code):
    require(type(exit_code) is int and 0 <= exit_code < len(OUTCOMES), 'Código de VULNMINER inesperado')
    schema_path = BUNDLE / SCHEMA
    require(digest(schema_path) == expected['bundle_hashes'][SCHEMA], 'Huella del esquema JSON inválida')
    validator = Draft202012Validator(read_json(schema_path), format_checker=Draft202012Validator.FORMAT_CHECKER)
    error = next(validator.iter_errors(report), None)
    require(error is None, f'Reporte fuera de JSON Schema 2020-12 en {error.json_path if error else "$"}')
    require(report['schema_version'] == expected['schema_version'], 'Versión de esquema distinta de la esperada')

    from vulnminer.ci.policy import load_policy

    manifest = model_manifest(BUNDLE, expected)
    policy = load_policy(BUNDLE / expected.get('policy_file', POLICY))
    require(policy.sha256 == expected['policy_sha256'], 'Huella de política aplicada inválida')
    verify_metadata(report['metadata'], expected, manifest, policy, exit_code)
    verify_files(report, expected, exit_code)
    blocking, reasons = 0, set()
    for finding in report['findings']:
        applied = policy.reasons(finding)
        require(finding['blocking'] == bool(applied) and finding['blocking_reasons'] == applied,
                'La decisión de un hallazgo contradice la política verificada')
        blocking += bool(applied)
        reasons.update(applied)
    result = report['result']
    reasons.update(item['code'] for item in result['errors'])
    decision = 2 if result['errors'] else int(blocking > 0)
    require(exit_code == decision == result['exit_code']
            and (result['status'], result['security_decision']) == OUTCOMES[exit_code]
            and result['blocking_reasons'] == sorted(reasons), 'Resultado del reporte incoherente con el proceso')
    verify_summary(report, blocking)
    return blocking
