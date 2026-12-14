"""Pull request identity, trusted control files and the final decision."""

from dataclasses import asdict, dataclass
import html
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.request import Request, urlopen


class ControlError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise ControlError(message)


def sha(value):
    require(isinstance(value, str) and re.fullmatch(r'[a-f0-9]{40}', value), 'SHA Git inválido')
    return value


def read_json(path):
    def unique_pairs(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), 'El JSON contiene claves duplicadas')
        return result

    def invalid_constant(_):
        raise ControlError('El JSON contiene un valor numérico inválido')

    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=unique_pairs,
                      parse_constant=invalid_constant)


def write_json(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')


def output(**values):
    with Path(os.environ['GITHUB_OUTPUT']).open('a', encoding='utf-8') as stream:
        for key, value in values.items():
            require('\n' not in str(value) and '\r' not in str(value), 'Salida de CI inválida')
            stream.write(f'{key}={value}\n')


@dataclass(frozen=True)
class Branch:
    ref: str
    commit: str
    repo_id: int

    @classmethod
    def read(cls, data):
        ref = data['ref']
        repo_id = (data['repo'] or {}).get('id')
        require(isinstance(ref, str) and ref, 'Nombre de rama inválido')
        require(type(repo_id) is int and repo_id > 0, 'Identidad de repositorio ausente o inválida')
        return cls(ref, sha(data['sha']), repo_id)


@dataclass(frozen=True)
class PullRequest:
    number: int
    head: Branch
    base: Branch

    @classmethod
    def read(cls, data):
        require(data['state'] == 'open', 'El PR debe estar abierto')
        require(type(data['number']) is int and data['number'] > 0, 'Número de PR inválido')
        return cls(data['number'], Branch.read(data['head']), Branch.read(data['base']))

    @classmethod
    def from_event(cls, event):
        require(event['action'] in ('opened', 'synchronize', 'reopened', 'edited'), 'Evento de PR inválido')
        pr = cls.read(event['pull_request'])
        require(pr.number == event['number'] and pr.base.repo_id == event['repository']['id'],
                'El repositorio de destino o el número del PR no coincide con el evento')
        _ = pr.stage
        return pr

    @property
    def stage(self):
        if self.base.ref == 'dev' and self.head.ref.startswith('feature/') and len(self.head.ref) > 8:
            return 'dev'
        if ((self.head.ref, self.base.ref) in (('dev', 'test'), ('test', 'main'))
                and self.head.repo_id == self.base.repo_id):
            return self.base.ref
        raise ControlError('Ruta rechazada. Se permiten feature/* → dev, dev → test y test → main. '
                           'Las promociones requieren el repositorio oficial.')

    def is_current(self, data):
        try:
            return self == PullRequest.read(data)
        except (ControlError, KeyError, TypeError, AttributeError):
            return False


def pull_request():
    require(os.environ['GITHUB_EVENT_NAME'] == 'pull_request', 'Se requiere un evento pull_request')
    return PullRequest.from_event(read_json(Path(os.environ['GITHUB_EVENT_PATH'])))


def git(repository, *args):
    result = subprocess.run(['git', '--no-replace-objects', '-C', str(repository), *args],
                            capture_output=True, check=False, timeout=120)
    require(result.returncode == 0, f'Git falló en {args[0]} (código {result.returncode})')
    return result.stdout


def checkout_sha(repository):
    return sha(git(repository, 'rev-parse', 'HEAD').decode('ascii').strip())


def integrated_commit(repository, pr, expected):
    require(checkout_sha(repository) == expected, 'El checkout no corresponde al SHA de integración')
    require(git(repository, 'rev-parse', '--is-shallow-repository').strip() == b'false',
            'El historial Git está incompleto')
    parents = git(repository, 'rev-list', '--parents', '-n', '1', expected).decode('ascii').split()
    require(parents == [expected, pr.base.commit, pr.head.commit],
            'Los padres del merge no coinciden con los SHA base y head del evento')
    ancestors = git(repository, 'merge-base', '--all', pr.base.commit, pr.head.commit).decode('ascii').split()
    require(len(ancestors) == 1, 'Git no determinó un ancestro común único')
    return sha(ancestors[0])


def tree(repository, commit):
    entries = {}
    for row in git(repository, 'ls-tree', '-r', '-z', commit).split(b'\0'):
        if row:
            metadata, name = row.split(b'\t', 1)
            require(metadata.split()[0] in (b'100644', b'100755'),
                    'El checkout contiene enlaces simbólicos o submódulos')
            entries[name.decode('utf-8')] = metadata
    return entries


def protected_path(name):
    parts = name.split('/')
    basename = parts[-1]
    return (name.startswith(('.github/', 'scripts/', 'security/', 'gateway/', 'audit-ms/alembic/'))
            or basename in {'CODEOWNERS', 'package.json', 'package-lock.json', '.env.example',
                            '.npmrc', '.dockerignore', '.gitattributes', '.gitignore', '.gitmodules', 'pytest.ini',
                            'pyproject.toml', 'conftest.py', 'nest-cli.json', 'alembic.ini'}
            or basename.startswith(('Dockerfile', 'docker-compose', 'compose.', 'requirements',
                                    'vitest.config', 'jest.config', 'tsconfig'))
            or any(part in ('test', 'tests', '__tests__') for part in parts[:-1])
            or basename.endswith(('.spec.ts', '.test.js')))


def verify_trusted_controls(candidate, trusted, merge):
    reference = checkout_sha(trusted)
    require(reference == sha(os.environ['DSS_CI_TRUSTED_SHA']), 'El snapshot de controles no es el autorizado')
    proposed = tree(candidate, merge)
    baseline = tree(trusted, reference)
    # Los insumos del escáner viven solo en el snapshot protegido.
    require(all(not name.startswith('security/') for name in proposed),
            'El árbol evaluado contiene un directorio security/ reservado a la fuente de confianza')
    protected = {name for name in proposed.keys() | baseline.keys()
                 if not name.startswith('security/') and protected_path(name)}
    require(all(proposed.get(name) == baseline.get(name) for name in protected),
            'El PR contiene controles distintos del snapshot autorizado. Requiere revisión y actualización de confianza.')
    require(not git(candidate, 'status', '--porcelain=v1', '--untracked-files=all'), 'Checkout de pruebas sucio')


def gate_reasons(jobs):
    reasons = []
    for job in ('branches', 'security', 'tests'):
        entry = jobs.get(job) or {}
        if entry.get('result') != 'success':
            reasons.append(f'{job}: estado {entry.get("result") or "ausente"}')
            continue
        evidence = entry.get('outputs') or {}
        artifact_id = evidence.get('artifact_id')
        artifact_digest = evidence.get('artifact_digest')
        if (evidence.get('verified') != 'true'
                or not isinstance(artifact_id, str) or not re.fullmatch(r'[1-9][0-9]*', artifact_id)
                or not isinstance(artifact_digest, str)
                or not re.fullmatch(r'(?:sha256:)?[a-f0-9]{64}', artifact_digest)):
            reasons.append(f'{job}: control o carga de evidencia sin confirmar')
    return reasons


def validate_current(pr, merge):
    repository = os.environ['GITHUB_REPOSITORY']
    require(re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repository), 'Repositorio inválido')
    request = Request(f'https://api.github.com/repos/{repository}/pulls/{pr.number}', headers={
        'Authorization': f'Bearer {os.environ["GATE_READ_TOKEN"]}',
        'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28',
    })
    with urlopen(request, timeout=15) as response:
        current = json.load(response)
    require(pr.is_current(current) and current.get('merge_commit_sha') == merge,
            'El head, la base o el merge del PR cambió. Se requiere una nueva validación.')


def branch_control(destination):
    event = read_json(Path(os.environ['GITHUB_EVENT_PATH']))
    raw = event.get('pull_request', {})
    report = {'source': raw.get('head', {}).get('ref'), 'target': raw.get('base', {}).get('ref'),
              'integration_sha': os.environ['GITHUB_SHA'], 'run_id': os.environ['GITHUB_RUN_ID'],
              'run_attempt': os.environ['GITHUB_RUN_ATTEMPT'], 'result': 'rejected'}
    try:
        pr = pull_request()
        report.update(asdict(pr), profile=pr.stage, result='allowed')
        output(verified='true', profile=pr.stage)
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        report['reason'] = str(error)
        raise
    finally:
        write_json(destination, report)


def final_control(destination):
    jobs = json.loads(os.environ['CONTROL_RESULTS'])
    reasons = gate_reasons(jobs)
    event = read_json(Path(os.environ['GITHUB_EVENT_PATH']))
    raw_pr = event.get('pull_request', {})
    merge = sha(os.environ['GITHUB_SHA'])
    branches = (jobs.get('branches') or {}).get('outputs') or {}
    security = (jobs.get('security') or {}).get('outputs') or {}
    tests = (jobs.get('tests') or {}).get('outputs') or {}
    if not reasons:
        try:
            pr = pull_request()
            require(security.get('integration_sha') == merge and tests.get('integration_sha') == merge
                    and all(item.get('profile') == pr.stage for item in (branches, security, tests)),
                    'Las evidencias no corresponden al merge y perfil esperados')
            require(security.get('status') == tests.get('status') == 'passed',
                    'El análisis o el ejecutor carece de un resultado satisfactorio')
            validate_current(pr, merge)
        except (ValueError, KeyError, TypeError, AttributeError, OSError) as error:
            reasons.append(f'Vigencia del PR: {error}')
    state = 'Rechazado' if reasons else 'Aprobado'
    fields = {
        'Rama de origen': raw_pr.get('head', {}).get('ref'),
        'Rama de destino': raw_pr.get('base', {}).get('ref'),
        'Head del PR': raw_pr.get('head', {}).get('sha'),
        'Merge del evento': merge,
        'Commits informados por VULNMINER': security.get('analyzed_shas'),
        'Versión de VULNMINER verificada': security.get('version'),
        'Resultado de seguridad': security.get('status') or (jobs.get('security') or {}).get('result'),
        'Hallazgos bloqueantes por árbol': security.get('blocking'),
        'Resultado de pruebas': tests.get('status') or (jobs.get('tests') or {}).get('result'),
        'Pruebas aprobadas': tests.get('passed'),
        'Estado final': state,
    }
    write_json(destination, {'summary': fields, 'reasons': reasons, 'controls': jobs,
                             'run_id': os.environ['GITHUB_RUN_ID'], 'run_attempt': os.environ['GITHUB_RUN_ATTEMPT']})
    require(not reasons, 'El Gate rechazó la integración. Consulta el resumen.')


def render_gate_summary(source):
    decision = read_json(source)
    fields = decision.get('summary', {'Estado final': 'Rechazado'})
    reasons = decision.get('reasons', [decision.get('reason', 'No se pudo evaluar el Gate')])
    if os.environ['GATE_UPLOAD_OUTCOME'] != 'success':
        fields['Estado final'] = 'Rechazado'
        reasons.append('La decisión del Gate no pudo cargarse como artefacto.')
    with Path(os.environ['GITHUB_STEP_SUMMARY']).open('a', encoding='utf-8') as stream:
        stream.write('## DevSecOps Gate\n\n')
        for label, value in fields.items():
            visible = 'Sin evidencia' if value in (None, '') else value
            stream.write(f'- **{label}** · <code>{html.escape(str(visible))}</code>\n')
        for reason in reasons:
            stream.write(f'- **Motivo de rechazo** · {html.escape(reason)}\n')
