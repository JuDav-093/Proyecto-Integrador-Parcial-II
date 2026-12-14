"""Entry points used by the workflow from the trusted checkout."""

import argparse
import os
from pathlib import Path
import sys

from control import branch_control, final_control, pull_request, render_gate_summary
from security_control import run_security
from tests_control import run_tests


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('control', choices=('branches', 'security', 'tests', 'gate', 'summary'))
    args = parser.parse_args()
    temporary = Path(os.environ['RUNNER_TEMP']).resolve()
    artifacts = temporary / f'dss-{args.control}-evidence'
    workspace = Path(os.environ['GITHUB_WORKSPACE']).resolve()
    if args.control == 'branches':
        return branch_control(artifacts / 'branch-validation.json')
    if args.control == 'gate':
        return final_control(artifacts / 'gate.json')
    if args.control == 'summary':
        return render_gate_summary(temporary / 'dss-gate-evidence/gate.json')
    runner = run_security if args.control == 'security' else run_tests
    return runner(workspace / 'candidate', workspace / 'trusted', temporary / f'dss-{args.control}-work',
                  artifacts, pull_request())


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        # Never echo free-form subprocess logs into the Actions command channel.
        print(f'Control fallido ({type(error).__name__}). Consulta las evidencias del job.', file=sys.stderr)
        raise SystemExit(1) from None
