"""Read a bounded, provenance-checked result from the upstream DSS run."""

from contextlib import closing
import hashlib
from http.client import HTTPSConnection
from io import BytesIO
import re
import stat
from urllib.parse import urlencode, urlsplit
import zipfile

from control import PullRequest, require, sha
from security_control import VERSION, WHEEL_SHA256
from telegram_notice import Context, MAX_REPORT, POLICY_SHA256, REPO_PATTERN, json_object, message_for


WORKFLOW = '.github/workflows/devsecops.yml'
MAX_ARCHIVE = 8 * 1024 * 1024
MAX_EXPANDED = 20 * 1024 * 1024
SECURITY_ENTRIES = frozenset({'security-execution.json', 'vulnminer-install.log', 'head-runtime.log', 'merge-runtime.log',
                              *(f'{tree}/{name}' for tree in ('head', 'merge') for name in (
                                  'analisis-ci.json', 'scan-execution.json', 'vulnminer.log')), 'head/', 'merge/'})


def positive(value):
    require(type(value) is int and value > 0, 'Identificador de GitHub inválido')
    return value


def digest_value(value):
    require(isinstance(value, str) and re.fullmatch(r'(?:sha256:)?[a-f0-9]{64}', value), 'SHA-256 de artefacto inválido')
    return value.removeprefix('sha256:')


def bounded_http(host, path, headers, limit):
    with closing(HTTPSConnection(host, timeout=10)) as connection:
        connection.request('GET', path, headers=headers)
        response = connection.getresponse()
        location = response.getheader('Location')
        if response.status == 302:
            return response.status, location, b''
        data = response.read(limit + 1)
        require(len(data) <= limit, 'Respuesta de GitHub demasiado grande')
        return response.status, location, data


class GitHub:
    def __init__(self, repository, token):
        require(re.fullmatch(REPO_PATTERN, repository) and token, 'Contexto GitHub inválido')
        self.prefix = f'/repos/{repository}/'
        self.headers = {'Authorization': f'Bearer {token}', 'User-Agent': 'DSS-Telegram-Notifier',
                        'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28'}

    def get(self, path):
        status, _, data = bounded_http('api.github.com', self.prefix + path, self.headers, 1024 * 1024)
        require(status == 200, 'GitHub no autorizó o no entregó la evidencia solicitada')
        return json_object(data)

    def download(self, artifact_id):
        status, location, _ = bounded_http('api.github.com', self.prefix + f'actions/artifacts/{artifact_id}/zip',
                                           self.headers, 8192)
        require(status == 302 and bool(location), 'GitHub no entregó el enlace de descarga')
        target = urlsplit(location)
        host = target.hostname or ''
        require(target.scheme == 'https' and target.netloc == host and not target.fragment
                and (host.endswith('.blob.core.windows.net') or host.endswith('.actions.githubusercontent.com')),
                'Destino de descarga no autorizado')
        # The signed storage URL already authorizes this download. Never forward the GitHub token.
        status, _, data = bounded_http(host, target.path + ('?' + target.query if target.query else ''), {}, MAX_ARCHIVE)
        require(status == 200, 'No se pudo descargar el ZIP de evidencias')
        return data


def archive_files(data, digest, allowed):
    require(len(data) <= MAX_ARCHIVE and hashlib.sha256(data).hexdigest() == digest_value(digest),
            'El ZIP excede el límite o no coincide con su SHA-256')
    try:
        with zipfile.ZipFile(BytesIO(data)) as archive:
            entries = archive.infolist()
            require(0 < len(entries) <= 16 and sum(item.file_size for item in entries) <= MAX_EXPANDED,
                    'Expansión del ZIP fuera de límites')
            names = set()
            for item in entries:
                file_type = stat.S_IFMT(item.external_attr >> 16)
                require(item.filename in allowed and item.filename not in names
                        and item.orig_filename == item.filename and item.file_size <= MAX_REPORT
                        and file_type in (0, stat.S_IFDIR if item.is_dir() else stat.S_IFREG)
                        and item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                        and not item.flag_bits & 1, 'Entrada de ZIP inesperada')
                names.add(item.filename)
            return {name: archive.read(name) for name in names if name.endswith('.json')}
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError) as error:
        require(False, f'Archivo ZIP inválido ({type(error).__name__})')


def run_artifact(api, run, name, allowed, receipt=None):
    query = urlencode({'name': name, 'per_page': 2})
    listing = api.get(f'actions/runs/{run["id"]}/artifacts?{query}')
    artifacts = listing['artifacts']
    require(listing['total_count'] == 1 and len(artifacts) == 1, 'Artefacto ausente o ambiguo')
    artifact = artifacts[0]
    owner = artifact['workflow_run']
    artifact_id = positive(artifact['id'])
    require(artifact['name'] == name and artifact['expired'] is False
            and (owner['id'], owner['repository_id'], owner['head_sha']) == (
                run['id'], run['repository']['id'], run['head_sha'])
            and positive(artifact['size_in_bytes']) <= MAX_ARCHIVE, 'Artefacto ajeno, vencido o demasiado grande')
    digest = digest_value(artifact['digest'])
    if receipt is not None:
        require(receipt['artifact_id'] == str(artifact_id) and digest_value(receipt['artifact_digest']) == digest,
                'El artefacto de seguridad difiere del registrado por el Gate')
    return archive_files(api.download(artifact_id), digest, allowed)


def succeeded_step(job, name):
    steps = [step for step in job['steps'] if step['name'] == name]
    return len(steps) == 1 and steps[0]['conclusion'] == 'success'


def jobs_for(api, run):
    document = api.get(f'actions/runs/{run["id"]}/attempts/{run["run_attempt"]}/jobs?per_page=100')
    jobs = document['jobs']
    require(document['total_count'] == len(jobs), 'Listado de jobs incompleto')
    result = {job['name']: job for job in jobs}
    require(len(jobs) == len(result) and all(job['run_id'] == run['id'] for job in jobs), 'Jobs ambiguos o ajenos')
    return result


def verify_workflow(api, context, run, record, default_sha, trusted_sha):
    stamp = sha(record['workflow_sha'])
    trusted_sha = sha(trusted_sha)
    require(record['trusted_sha'] == trusted_sha and trusted_sha not in (context.pr.head.commit, context.merge),
            'El productor no usó el snapshot autorizado')
    anchor = api.get('git/ref/heads/ci-trusted')
    require(anchor['ref'] == 'refs/heads/ci-trusted' and anchor['object']['sha'] == trusted_sha,
            'El snapshot configurado no coincide con ci-trusted')
    require(stamp in (context.pr.head.commit, context.pr.base.commit, context.merge, trusted_sha),
            'SHA del workflow productor inesperado')
    graph = api.get(f'git/commits/{context.merge}')
    require(graph['sha'] == context.merge and [parent['sha'] for parent in graph['parents']] == [
        context.pr.base.commit, context.pr.head.commit], 'Ancestros del merge incoherentes')
    refs = {sha(default_sha), context.merge, context.pr.head.commit, context.pr.base.commit, trusted_sha}
    documents = [api.get(f'contents/{WORKFLOW}?ref={ref}') for ref in refs]
    require(all(item['type'] == 'file' and item['path'] == WORKFLOW for item in documents)
            and len({sha(item['sha']) for item in documents}) == 1, 'El YAML del productor difiere de la fuente confiable')
    require(run['head_sha'] in (context.pr.head.commit, context.merge), 'El run se asocia a otro commit')


def event_run(api, event, repository):
    fired = event['workflow_run']
    repo_id = positive(event['repository']['id'])
    run_id, attempt = positive(fired['id']), positive(fired['run_attempt'])
    require(event['action'] == 'completed' and event['repository']['full_name'] == repository,
            'Evento de notificación ajeno')
    run = api.get(f'actions/runs/{run_id}/attempts/{attempt}')
    workflow = api.get('actions/workflows/devsecops.yml')
    require(workflow['path'] == WORKFLOW and run['path'].split('@', 1)[0] == WORKFLOW
            and run['workflow_id'] == fired['workflow_id'] == positive(workflow['id'])
            and (run['id'], run['run_attempt']) == (run_id, attempt)
            and run['repository']['id'] == fired['repository']['id'] == repo_id
            and run['repository']['full_name'] == repository and run['head_sha'] == fired['head_sha']
            and run['event'] == fired['event'] == 'pull_request' and run['status'] == 'completed'
            and run['conclusion'] == fired['conclusion'] == 'failure', 'Ejecución de origen no autorizada')
    return run


def context_for(api, run):
    links = run['pull_requests']
    require(len(links) == 1, 'GitHub no asoció un PR inequívoco a la ejecución')
    snapshot = links[0]
    number = positive(snapshot['number'])
    current = api.get(f'pulls/{number}')
    pr = PullRequest.read(current)
    require(pr.number == number and pr.base.repo_id == run['repository']['id']
            and pr.head.repo_id == run['head_repository']['id'] and pr.head.ref == run['head_branch']
            and all((side['ref'], side['sha'], side['repo']['id']) == (branch.ref, branch.commit, branch.repo_id)
                    for side, branch in ((snapshot['head'], pr.head), (snapshot['base'], pr.base))),
            'El PR fue actualizado o no coincide con el evento')
    return Context(run['repository']['full_name'], run['actor']['login'], current['user']['login'], pr,
                   sha(current['merge_commit_sha']), run['id'], run['run_attempt'])


def blocked_reports(evidence, context, execution):
    targets = {'merge': context.merge}
    if context.pr.stage == 'dev':
        targets['head'] = context.pr.head.commit
    require(set(execution['scans']) == targets.keys(), 'Inventario de árboles analizados incompleto')
    selected = []
    for label, record in execution['scans'].items():
        if type(record.get('exit_code')) is not int or record['exit_code'] != 1:
            continue
        recorded = json_object(evidence[f'{label}/scan-execution.json'])
        data = evidence[f'{label}/analisis-ci.json']
        require(record == recorded and record['report_valid'] is True and record['status'] == 'blocked'
                and record['analyzed_sha'] == record['requested_sha'] == targets[label]
                and record['base_sha'] == context.pr.base.commit
                and hashlib.sha256(data).hexdigest() == digest_value(record['report_sha256']),
                'Reporte bloqueante sin constancia válida de ejecución')
        report = json_object(data)
        require(type(record['blocking']) is int and record['blocking'] == report['summary']['findings_blocking'],
                'El número de bloqueantes difiere de la constancia de ejecución')
        selected.append((label, report))
    return selected


def collect_message(api, event, repository, default_sha, trusted_sha):
    run = event_run(api, event, repository)
    jobs = jobs_for(api, run)
    security, gate, branches = (jobs[name] for name in ('VULNMINER DSS', 'DevSecOps Gate', 'Validación de ramas DSS'))
    if (security['conclusion'], gate['conclusion'], branches['conclusion']) != ('failure', 'failure', 'success'):
        return None
    require(succeeded_step(security, 'Guardar evidencia del análisis')
            and succeeded_step(gate, 'Guardar decisión del Gate'), 'GitHub no confirmó la carga de evidencias')
    context = context_for(api, run)
    gate_files = run_artifact(api, run, f'dss-gate-{context.attempt}', {'gate.json'})
    decision = json_object(gate_files['gate.json'])
    summary = decision['summary']
    security_control = decision['controls']['security']
    require(decision['run_id'] == str(context.run_id) and decision['run_attempt'] == str(context.attempt)
            and summary['Estado final'] == 'Rechazado' and summary['Merge del evento'] == context.merge
            and summary['Head del PR'] == context.pr.head.commit and summary['Rama de origen'] == context.pr.head.ref
            and summary['Rama de destino'] == context.pr.base.ref and security_control['result'] == 'failure',
            'La decisión del Gate no corresponde al PR')
    payload = run_artifact(api, run, f'dss-security-{context.attempt}', SECURITY_ENTRIES, security_control['outputs'])
    execution = json_object(payload['security-execution.json'])
    if not any(type(scan.get('exit_code')) is int and scan['exit_code'] == 1 for scan in execution['scans'].values()):
        return None
    require(execution['run_id'] == str(context.run_id) and execution['run_attempt'] == str(context.attempt)
            and execution['profile'] == context.pr.stage and execution['integration_sha'] == context.merge
            and execution['version'] == VERSION and execution['policy_sha256'] == POLICY_SHA256
            and execution['wheel_sha256'] == WHEEL_SHA256, 'Constancia de ejecución ajena o incoherente')
    verify_workflow(api, context, run, execution, default_sha, trusted_sha)
    return message_for(context, blocked_reports(payload, context, execution))
