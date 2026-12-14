"""Stage only named reports and keep credentials out of CI artifacts."""

import os
from pathlib import Path
import re
import stat

from control import require


PRIVATE_DATA = re.compile(
    r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----'
    r'|\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b'
    r'|\b(?:gh[pousr]_\w+|github_pat_\w+)\b'
    r'|(?<=://)[^\s:/]+:[^\s/@]+(?=@)',
    re.DOTALL,
)
EPHEMERAL_HEX = re.compile(r'[a-fA-F0-9]{64}')
MAX_REPORT_BYTES = 32 * 1024 * 1024


def regular_text(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= MAX_REPORT_BYTES,
            f'Evidencia no regular o demasiado grande: {path.name}')
    return path.read_bytes().decode('utf-8', errors='strict')


def stage_test_file(source, destination):
    content = regular_text(source)
    content = EPHEMERAL_HEX.sub('[REDACTED]', PRIVATE_DATA.sub('[REDACTED]', content))
    destination.write_text(content, encoding='utf-8', newline='')


def child_environment(home: Path):
    home.mkdir(exist_ok=True)
    return {'PATH': os.environ['PATH'], 'HOME': str(home), 'TMPDIR': os.environ['RUNNER_TEMP'],
            'LANG': 'C.UTF-8', 'PYTHONNOUSERSITE': '1', 'PYTHONDONTWRITEBYTECODE': '1'}
