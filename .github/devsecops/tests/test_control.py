import unittest
from unittest.mock import patch

from control import ControlError, PullRequest, gate_reasons, integrated_commit, protected_path


def event(source, target, source_id=42):
    return {
        'action': 'synchronize', 'number': 7, 'repository': {'id': 42},
        'pull_request': {
            'number': 7, 'state': 'open',
            'head': {'ref': source, 'sha': 'a' * 40, 'repo': {'id': source_id}},
            'base': {'ref': target, 'sha': 'b' * 40, 'repo': {'id': 42}},
        },
    }


class BranchTests(unittest.TestCase):
    def test_allowed_routes(self):
        for source, target, repo in [('feature/login', 'dev', 42),
                                     ('feature/fork', 'dev', 43),
                                     ('dev', 'test', 42), ('test', 'main', 42)]:
            with self.subTest(source=source, target=target, repo=repo):
                self.assertEqual(PullRequest.from_event(event(source, target, repo)).stage, target)

    def test_rejected_routes(self):
        for source, target, repo in [('feature/', 'dev', 42), ('feature/a', 'test', 42),
                                     ('feature/a', 'main', 42), ('dev', 'main', 42),
                                     ('test', 'dev', 42), ('main', 'main', 42),
                                     ('dev', 'test', 43), ('test', 'main', 43),
                                     ('feature/a', 'other', 42), ('feature/a', 'dev', None)]:
            with self.subTest(source=source, target=target, repo=repo), self.assertRaises(ControlError):
                PullRequest.from_event(event(source, target, repo))

    def test_retarget_and_repository_metadata(self):
        edited = event('dev', 'test')
        edited['action'] = 'edited'
        self.assertEqual(PullRequest.from_event(edited).stage, 'test')
        edited['repository']['id'] = 43
        with self.assertRaises(ControlError):
            PullRequest.from_event(edited)

    def test_freshness_checks_both_commits_and_both_refs(self):
        original = event('dev', 'test')
        pr = PullRequest.from_event(original)
        self.assertTrue(pr.is_current(original['pull_request']))
        for side, field, new_value in [('base', 'sha', 'c' * 40), ('head', 'sha', 'd' * 40),
                                       ('base', 'ref', 'main'), ('head', 'ref', 'other'),
                                       ('head', 'repo', {'id': 99})]:
            with self.subTest(side=side, field=field):
                current = event('dev', 'test')['pull_request']
                current[side][field] = new_value
                self.assertFalse(pr.is_current(current))


def successful_jobs():
    return {job: {'result': 'success', 'outputs': {
        'verified': 'true', 'artifact_id': '123', 'artifact_digest': 'f' * 64,
    }} for job in ('branches', 'security', 'tests')}


class GateTests(unittest.TestCase):
    def test_all_controls_with_evidence(self):
        self.assertEqual(gate_reasons(successful_jobs()), [])

    def test_every_non_success_state_blocks_each_job(self):
        for job in successful_jobs():
            for state in ('failure', 'cancelled', 'skipped', '', 'neutral', 'unexpected'):
                with self.subTest(job=job, state=state):
                    jobs = successful_jobs()
                    jobs[job]['result'] = state
                    self.assertTrue(gate_reasons(jobs))

    def test_missing_control_or_evidence_blocks(self):
        for job in successful_jobs():
            with self.subTest(job=job):
                jobs = successful_jobs()
                del jobs[job]
                self.assertTrue(gate_reasons(jobs))
            for field in ('verified', 'artifact_id', 'artifact_digest'):
                with self.subTest(job=job, field=field):
                    jobs = successful_jobs()
                    del jobs[job]['outputs'][field]
                    self.assertTrue(gate_reasons(jobs))

    def test_invalid_attestations_block(self):
        for digest in ('incorrecto', None, 42):
            jobs = successful_jobs()
            jobs['tests']['outputs']['artifact_digest'] = digest
            self.assertTrue(gate_reasons(jobs))


class CommitTests(unittest.TestCase):
    def test_checkout_must_match_both_parents_and_have_one_merge_base(self):
        pr = PullRequest.from_event(event('feature/a', 'dev'))
        merge, common = 'c' * 40, 'd' * 40
        parents = f'{merge} {pr.base.commit} {pr.head.commit}'.encode()
        for git_outputs, valid in [([b'false', parents, common.encode()], True),
                                   ([b'true'], False), ([b'false', parents[::-1]], False),
                                   ([b'false', parents, f'{common}\n{merge}'.encode()], False)]:
            with self.subTest(valid=valid, outputs=git_outputs):
                with patch('control.checkout_sha', return_value=merge), patch('control.git', side_effect=git_outputs):
                    if valid:
                        self.assertEqual(integrated_commit('candidate', pr, merge), common)
                    else:
                        with self.assertRaises(ControlError):
                            integrated_commit('candidate', pr, merge)

    def test_control_paths_cover_evidence_producers(self):
        paths = ('scripts/run_checks.py', '.github/CODEOWNERS', '.github/workflows/devsecops.yml',
                 'docker-compose.test.yml', 'security/security-policy.yml', 'audit-ms/Dockerfile',
                 'ms-users-nestjs/src/app.controller.spec.ts', 'audit-ms/tests/test_api.py',
                 'stego-ms/package-lock.json')
        self.assertTrue(all(protected_path(path) for path in paths))
        self.assertFalse(protected_path('ms-users-nestjs/src/auth/auth.service.ts'))
