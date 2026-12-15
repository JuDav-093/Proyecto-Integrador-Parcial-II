"""Generate a shadow decision from a verified scan and a protected registry."""

import argparse
from collections import Counter
from dataclasses import dataclass
from datetime import date, datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys

import yaml

BUNDLE = Path(__file__).resolve().parent
sys.path[:0] = [str(BUNDLE), str(BUNDLE.parent / '.github/devsecops')]
from control import ControlError, checkout_sha, git, read_json, require, sha, tree


REGISTRY_PATH = 'security/security-exceptions.yml'
FIELDS = {'finding_id', 'fingerprint', 'service', 'file', 'categories', 'cwe', 'evidence_paths',
          'evidence_sha256', 'kind', 'status', 'reason', 'review_evidence', 'approval'}


@dataclass(frozen=True)
class Registry:
    commit: str
    sha256: str
    entries: list


class UniqueKeysLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        fields = [self.construct_object(key) for key, _ in node.value]
        require(all(type(key) is str for key in fields) and len(fields) == len(set(fields)),
                'Claves inválidas o repetidas en el registro')
        return super().construct_mapping(node, deep=deep)


def read_registry(trusted, trusted_sha, analyzed_sha, pr_head):
    anchor = sha(trusted_sha)
    require(anchor not in (sha(analyzed_sha), sha(pr_head)) and checkout_sha(trusted) == anchor,
            'No se confirmó una referencia de confianza separada')
    content = git(trusted, 'cat-file', 'blob', f'{anchor}:{REGISTRY_PATH}')
    require(0 < len(content) <= 1024 * 1024, 'Tamaño inválido para el registro')
    require(not any(isinstance(token, (yaml.AnchorToken, yaml.AliasToken)) for token in yaml.scan(content)),
            'El registro no admite anclas ni alias')
    document = yaml.load(content, Loader=UniqueKeysLoader)
    require(isinstance(document, dict) and document.keys() == {'version', 'exceptions'}
            and type(document['version']) is int and document['version'] == 1
            and isinstance(document['exceptions'], list), 'Formato inválido para el registro')
    return Registry(anchor, hashlib.sha256(content).hexdigest(), document['exceptions'])


def literal_path(value):
    return (isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9_./-]+', value)
            and value == PurePosixPath(value).as_posix() and not value.startswith('/')
            and all(part not in ('', '.', '..', '.git') for part in value.split('/')))


def evidence_sha256(candidate, commit, paths):
    require(isinstance(paths, list) and paths and all(literal_path(path) for path in paths)
            and len(paths) == len(set(paths)), 'Rutas de evidencia inválidas')
    entries = tree(candidate, sha(commit))
    require(set(paths) <= entries.keys(), 'La evidencia no pertenece al árbol analizado')
    content = {path: hashlib.sha256(git(candidate, 'cat-file', 'blob', f'{commit}:{path}')).hexdigest()
               for path in paths}
    return hashlib.sha256(json.dumps(content, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def valid_text(value):
    return type(value) is str and bool(value.strip())


def approval_reason(entry, today):
    if entry['status'] == 'pending':
        return 'pending_approval' if entry['approval'] is None else 'invalid_approval'
    approval = entry['approval']
    fields = {'by', 'reference', 'approved_on', 'expires_on'}
    if (entry['status'] != 'approved' or not isinstance(approval, dict) or approval.keys() != fields
            or not all(valid_text(approval[field]) for field in fields)):
        return 'invalid_approval'
    try:
        approved = date.fromisoformat(approval['approved_on'])
        expires = date.fromisoformat(approval['expires_on'])
    except ValueError:
        return 'invalid_approval'
    if approved > today or approved >= expires or (approved.isoformat(), expires.isoformat()) != (
            approval['approved_on'], approval['expires_on']):
        return 'invalid_approval'
    return 'expired' if today >= expires else None


def match_entry(entry, matches, evidence, today):
    if (entry.keys() != FIELDS or not re.fullmatch(r'[a-f0-9]{24}', entry.get('finding_id', ''))
            or entry['kind'] not in ('false_positive', 'accepted_risk')
            or not valid_text(entry['reason']) or not valid_text(entry['review_evidence'])):
        return 'invalid_entry'
    if len(matches) != 1:
        return 'finding_missing_or_ambiguous'
    finding = matches[0]
    if any(entry[key] != finding[key] for key in ('service', 'file', 'cwe', 'fingerprint')):
        return 'identity_changed'
    categories = sorted(set(finding['owasp_web_categories'] + finding['owasp_api_categories']))
    if entry['categories'] != categories:
        return 'identity_changed'
    paths = entry['evidence_paths']
    if (not isinstance(paths, list) or entry['file'] not in paths or not all(literal_path(path) for path in paths)
            or len(paths) != len(set(paths)) or not isinstance(entry['evidence_sha256'], str)
            or not re.fullmatch(r'[a-f0-9]{64}', entry['evidence_sha256'])):
        return 'invalid_evidence'
    try:
        if evidence(paths) != entry['evidence_sha256']:
            return 'evidence_changed'
    except (OSError, ValueError):
        return 'invalid_evidence'
    return approval_reason(entry, today)


def evaluate(report, exit_code, validate, registry, evidence, today):
    """Compute a shadow decision without rewriting the report or changing CI."""
    outcome = {'mode': 'shadow', 'original': {'exit_code': exit_code, 'report_valid': False},
               'registry': None, 'authorized': [], 'rejected': [], 'remaining_blockers': None,
               'effective_decision': 'blocked', 'hypothetical_if_pending_approved': None}
    try:
        validate()
    except (OSError, ValueError, TypeError, KeyError) as error:
        outcome['reason'] = f'invalid_report: {error}'
        return outcome

    blockers = [finding for finding in report['findings'] if finding['blocking']]
    outcome['original'].update(report_valid=True, status=report['result']['status'],
                               decision=report['result']['security_decision'], blockers=blockers)
    outcome['remaining_blockers'] = blockers
    if type(exit_code) is not int or exit_code not in (0, 1):
        outcome['reason'] = 'scanner_execution_error'
        return outcome
    if registry is None:
        outcome['reason'] = 'trusted_registry_unavailable'
        return outcome

    outcome['registry'] = {'commit': registry.commit, 'sha256': registry.sha256}
    entries = [entry for entry in registry.entries if isinstance(entry, dict)
               and isinstance(entry.get('finding_id'), str)]
    if len(entries) != len(registry.entries):
        outcome['reason'] = 'invalid_registry_entry'
        return outcome
    counts = Counter(entry['finding_id'] for entry in entries)
    authorized, pending = set(), set()
    for entry in entries:
        finding_id = entry['finding_id']
        matches = [finding for finding in blockers if finding['id'] == finding_id]
        rejection = 'duplicate_exception' if counts[finding_id] != 1 else match_entry(entry, matches, evidence, today)
        if rejection:
            outcome['rejected'].append({'id': finding_id, 'reason': rejection})
            if rejection == 'pending_approval':
                pending.add(finding_id)
        else:
            authorized.add(finding_id)
            outcome['authorized'].append({'id': finding_id, 'kind': entry['kind'], 'approval': entry['approval']})
    remaining = [finding for finding in blockers if finding['id'] not in authorized]
    hypothetical = sum(finding['id'] not in pending for finding in remaining)
    outcome.update(remaining_blockers=remaining, effective_decision='blocked' if remaining else 'passed',
                   hypothetical_if_pending_approved={'ids': sorted(pending), 'remaining_count': hypothetical,
                                                     'decision': 'blocked' if hypothetical else 'passed'})
    return outcome


def main():
    from security_control import verify_bundle
    from vulnminer_contract import validate_report

    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('candidate', 'trusted', 'context', 'execution', 'report', 'output'):
        parser.add_argument(f'--{name}', type=Path, required=True)
    parser.add_argument('--pr-head', required=True)
    args = parser.parse_args()
    context = read_json(args.context)
    record = read_json(args.execution)
    code = record.get('exit_code')
    head = context['analyzed_sha']
    candidate = args.candidate.resolve()
    config_error = None
    try:
        registry = read_registry(args.trusted.resolve(), os.environ.get('DSS_CI_TRUSTED_SHA', ''), head, args.pr_head)
    except (OSError, ValueError, yaml.YAMLError) as error:
        registry, config_error = None, str(error)
    try:
        report = read_json(args.report)
        parse_error = None
    except (OSError, ValueError) as error:
        report, parse_error = {}, str(error)

    def validate():
        require(parse_error is None, parse_error)
        require(record.get('report_valid') is True and record.get('requested_sha') == head
                and checkout_sha(candidate) == sha(head), 'La ejecución no corresponde al árbol evaluado')
        hashes = verify_bundle(BUNDLE)
        context.update(bundle_hashes=hashes, policy_sha256=hashes['security-policy.yml'],
                       head_paths=set(tree(candidate, head)))
        validate_report(report, context, code)

    outcome = evaluate(report, code, validate, registry, lambda paths: evidence_sha256(candidate, head, paths),
                       datetime.now(timezone.utc).date())
    if config_error is not None:
        outcome['registry_error'] = config_error
    if args.report.is_file():
        outcome['original']['sha256'] = hashlib.sha256(args.report.read_bytes()).hexdigest()
    with args.output.open('x', encoding='utf-8') as stream:
        json.dump(outcome, stream, indent=2, ensure_ascii=False)
        stream.write('\n')


if __name__ == '__main__':
    main()
