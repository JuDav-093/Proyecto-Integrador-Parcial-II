"""Validate and summarize DSS findings, then send plain text to Telegram."""

from collections import Counter
from contextlib import closing
from dataclasses import dataclass
from http.client import HTTPSConnection, HTTPException
import json
from pathlib import Path
import re
from time import sleep

from control import ControlError, PullRequest, require, sha
from evidence import EPHEMERAL_HEX, PRIVATE_DATA
from security_control import VERSION


# Huella de security-policy-dss.yml, la política que aplica el control DSS.
POLICY_SHA256 = '5a02eb2eb8df94c7934d58df0059c817cf475c17e2bc77d46d755350aa9684a3'
MODELS = {'binary_classifier.joblib': '957e2c1d289ef641fe351d944fa21dcb556dc88a3d84a0de239ba7bbf3d604ff',
          'multilabel_classifier.joblib': '9aa9d9390d9bca16b40813ec2c9f26abe486bcc17cd9dfa496ab7b13fe729850'}
MAX_REPORT = 8 * 1024 * 1024
MAX_MESSAGE = 4096
MAX_TELEGRAM_RESPONSE = 64 * 1024
SEVERITIES = ('Crítica', 'Alta', 'Media', 'Baja', 'Informativa')
VERIFICATION = {'Pendiente de revisión', 'Requiere verificación'}
SERVICES = {'auth-ms': 'AUTH', 'stego-ms': 'STEGO', 'audit-migrate': 'AUDIT', 'audit-service': 'AUDIT',
            'Proyecto_P1_DSS': 'Raíz DSS', 'Proyecto_P2_DSS': 'Raíz DSS',
            'candidate': 'Raíz DSS', 'api-gateway': 'Nginx'}
REPO_PATTERN = r'[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}'


@dataclass(frozen=True)
class Context:
    repository: str
    actor: str
    author: str
    pr: PullRequest
    merge: str
    run_id: int
    attempt: int


def json_object(data):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), 'JSON con claves duplicadas')
        return result

    def invalid_constant(_):
        raise ControlError('Valor numérico JSON inválido')

    try:
        result = json.loads(data.decode('utf-8'), object_pairs_hook=unique, parse_constant=invalid_constant)
    except (UnicodeError, ValueError, RecursionError) as error:
        raise ControlError('JSON inválido') from error
    require(type(result) is dict, 'El JSON debe ser un objeto')
    return result


def read_report(path):
    with Path(path).open('rb') as stream:
        data = stream.read(MAX_REPORT + 1)
    require(len(data) <= MAX_REPORT, 'Reporte demasiado grande')
    return json_object(data)


def categories(finding, key, pattern):
    values = finding.get(key)
    require(type(values) is list and len(values) <= 10 and all(
        isinstance(value, str) and re.fullmatch(pattern, value) for value in values), 'Categorías OWASP inválidas')
    require(len(set(values)) == len(values), 'Categorías OWASP duplicadas')
    return values


def validate_findings(report):
    findings = report.get('findings')
    require(type(findings) is list and len(findings) <= 20_000, 'Inventario de hallazgos inválido')
    rows = {}
    for item in findings:
        require(type(item) is dict, 'Hallazgo inválido')
        key, fingerprint, service = item.get('id'), item.get('fingerprint'), item.get('service')
        require(isinstance(key, str) and re.fullmatch(r'[a-f0-9]{24}', key) and key not in rows
                and isinstance(fingerprint, str) and re.fullmatch(r'[a-f0-9]{64}', fingerprint)
                and isinstance(service, str) and 0 < len(service) <= 160, 'Identidad de hallazgo inválida')
        severity, verification = item.get('severity'), item.get('verification_status')
        require(severity in SEVERITIES and isinstance(verification, str) and verification in VERIFICATION
                and type(item.get('blocking')) is bool, 'Clasificación del hallazgo inválida')
        labels = (categories(item, 'owasp_web_categories', r'A(?:0[1-9]|10):2025')
                  + categories(item, 'owasp_api_categories', r'API(?:[1-9]|10):2023'))
        require(type(item.get('category_scores')) is dict and set(labels) == item['category_scores'].keys(),
                'Etiquetas de clasificación incoherentes')
        reasons = []
        if severity in ('Crítica', 'Alta'):
            reasons.append(f'blocking_severity:{"critical" if severity == "Crítica" else "high"}')
        if not labels:
            reasons.append('uncategorized_finding')
        require(item.get('blocking_reasons') == reasons and item['blocking'] == bool(reasons),
                'El hallazgo contradice la política activa')
        rows[key] = (fingerprint, service, severity, tuple(sorted(labels)), item['blocking'])

    summary = report['summary']
    blocked = sum(row[-1] for row in rows.values())
    counts = {'findings_total': len(rows), 'findings_blocking': blocked,
              'findings_nonblocking': len(rows) - blocked, 'analysis_errors': 0}
    require(blocked > 0 and all(type(summary.get(key)) is int and summary[key] == value
                                for key, value in counts.items()), 'Conteos del reporte incoherentes')
    return rows


def validate_report(context, label, report):
    require(report.get('schema_version') == '1.0' and all(type(report.get(key)) is dict for key in (
        'metadata', 'scope', 'files', 'summary', 'comparison', 'result')), 'Estructura de analisis-ci.json inválida')
    require(label == 'merge' or (label == 'head' and context.pr.stage == 'dev'), 'Árbol de análisis inválido')
    metadata, result = report['metadata'], report['result']
    expected = {'repository': context.repository, 'actor': context.actor, 'pr_number': context.pr.number,
                'source_branch': context.pr.head.ref, 'target_branch': context.pr.base.ref,
                'base_sha': context.pr.base.commit, 'run_id': str(context.run_id),
                'head_sha': context.merge if label == 'merge' else context.pr.head.commit,
                'mode': 'incremental' if context.pr.stage == 'dev' else 'full',
                'vulnminer_version': VERSION, 'model_version': '2.0.1', 'model_artifact_sha256': MODELS}
    require(all(metadata.get(key) == value for key, value in expected.items())
            and type(metadata.get('policy')) is dict and metadata['policy'].get('sha256') == POLICY_SHA256,
            'El reporte no coincide con la ejecución, el PR, el modelo o la política')
    require(type(metadata['pr_number']) is int and type(result.get('exit_code')) is int
            and result['exit_code'] == 1 and result.get('status') == 'blocked'
            and result.get('security_decision') == 'policy_violated' and result.get('errors') == [],
            'El reporte no acredita un bloqueo por hallazgos')
    return validate_findings(report)


def safe_label(value, pattern, limit):
    if (isinstance(value, str) and len(value) <= limit and re.fullmatch(pattern, value)
            and not PRIVATE_DATA.search(value) and not EPHEMERAL_HEX.search(value)):
        return value
    return '[omitido]'


def message_size(value):
    return len(value.encode('utf-16-le')) // 2


def message_for(context, reports):
    # Count a finding once if the two DEV trees report identical identity and classification.
    inventory = {}
    commits = []
    labels = set()
    for label, report in reports:
        require(label not in labels, 'Árbol de análisis duplicado')
        for finding_id, row in validate_report(context, label, report).items():
            identity = (finding_id, *row[:-1])
            inventory[identity] = inventory.get(identity, False) or row[-1]
        commits.append(f'{label} {sha(report["metadata"]["head_sha"])}')
        labels.add(label)
    require(bool(inventory), 'No hay reportes bloqueantes verificables')
    blockers = [row for row, blocking in inventory.items() if blocking]
    affected = Counter(SERVICES.get(row[2], 'Otros componentes') for row in blockers)
    severities = Counter(row[3] for row in blockers)
    categories_count = Counter(label for row in blockers for label in (row[4] or ('Sin categoría',)))
    repo = safe_label(context.repository, REPO_PATTERN, 201)
    author = safe_label(context.author, r'[A-Za-z0-9-]{1,39}(?:\[bot\])?', 45)
    source = safe_label(context.pr.head.ref, r'[A-Za-z0-9._/-]{1,110}', 110)
    link = f'https://github.com/{repo}/actions/runs/{context.run_id}/attempts/{context.attempt}'
    require(repo != '[omitido]' and type(context.run_id) is int and context.run_id > 0
            and type(context.attempt) is int and context.attempt > 0
            and type(context.pr.number) is int and context.pr.number > 0, 'Enlace de ejecución inválido')

    def counts(counter):
        return ', '.join(f'{label} {amount}' for label, amount in sorted(counter.items()))

    text = '\n'.join((
        'DSS · Integración bloqueada',
        f'Repositorio: {repo}', f'Responsable en GitHub: {author}',
        f'PR #{context.pr.number} · {source} → {context.pr.base.ref}',
        f'Commits analizados: {" · ".join(commits)}',
        f'Hallazgos potenciales del análisis: {len(inventory)} · Bloqueantes: {len(blockers)}',
        f'Componentes afectados (bloqueantes): {counts(affected)}',
        f'OWASP (bloqueantes): {counts(categories_count)}',
        f'Severidad (bloqueantes): {counts(severities)}',
        'Las vulnerabilidades confirmadas requieren revisión humana. Este reporte contiene señales del modelo.',
        f'Ejecución de GitHub Actions: {link}',
    ))
    require(message_size(text) <= MAX_MESSAGE, 'El resumen supera el límite de Telegram')
    return text


def post_telegram(token, chat, message):
    payload = json.dumps({'chat_id': int(chat), 'text': message,
                          'link_preview_options': {'is_disabled': True}}, ensure_ascii=False).encode('utf-8')
    with closing(HTTPSConnection('api.telegram.org', timeout=8)) as connection:
        connection.request('POST', f'/bot{token}/sendMessage', payload, {'Content-Type': 'application/json'})
        response = connection.getresponse()
        return response.status, response.read(MAX_TELEGRAM_RESPONSE + 1)


def send_message(message, token, chat, request=post_telegram, wait=sleep):
    if not token or not chat:
        return {'status': 'missing_credentials', 'attempts': 0}
    if not re.fullmatch(r'[0-9]{5,16}:[A-Za-z0-9_-]{20,100}', token) or not re.fullmatch(r'-?[1-9][0-9]{0,15}', chat):
        return {'status': 'invalid_credentials', 'attempts': 0}
    if not message or message_size(message) > MAX_MESSAGE:
        return {'status': 'message_too_long', 'attempts': 0}

    for attempt in range(1, 4):
        try:
            status, data = request(token, chat, message)
        except TimeoutError:
            return {'status': 'timeout', 'attempts': attempt}
        except (OSError, HTTPException):
            return {'status': 'network_error', 'attempts': attempt}
        try:
            require(len(data) <= MAX_TELEGRAM_RESPONSE, 'Respuesta demasiado grande')
            response = json_object(data)
        except ControlError:
            response = {}
        if status == 200:
            result = response.get('result')
            message_id = result.get('message_id') if isinstance(result, dict) else None
            if response.get('ok') is True and type(message_id) is int and message_id > 0:
                return {'status': 'sent', 'attempts': attempt, 'message_id': message_id}
            return {'status': 'invalid_response', 'attempts': attempt}
        parameters = response.get('parameters')
        delay = parameters.get('retry_after') if isinstance(parameters, dict) else None
        if status == 429 and attempt < 3 and type(delay) is int and 1 <= delay <= 5:
            wait(delay)
            continue
        return {'status': 'http_error', 'attempts': attempt, 'http_status': status}
