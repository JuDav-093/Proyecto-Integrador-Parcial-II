"""Workflow entry points. Only the send step reads Telegram credentials."""

import argparse
from base64 import b64decode, b64encode
from binascii import Error as Base64Error
from http.client import HTTPException
import os
from pathlib import Path

from control import ControlError, output, require, write_json
from evidence import PRIVATE_DATA
from telegram_github import GitHub, collect_message
from telegram_notice import MAX_MESSAGE, json_object, message_size, send_message


def record(name, result):
    destination = Path(os.environ['RUNNER_TEMP']) / name
    write_json(destination, result)
    # Only internal status enums and numeric counters reach GitHub's logs or summary.
    print(f'Telegram · {result["status"]}')
    with Path(os.environ['GITHUB_STEP_SUMMARY']).open('a', encoding='utf-8') as stream:
        stream.write(f'## Telegram DSS\n\n- Estado: `{result["status"]}`\n')
        if 'attempts' in result:
            stream.write(f'- Intentos HTTP: {result["attempts"]}\n')
        if 'http_status' in result:
            stream.write(f'- Código HTTP: {result["http_status"]}\n')


def prepare():
    result = {'status': 'invalid_source'}
    try:
        require(os.environ['GITHUB_EVENT_NAME'] == 'workflow_run', 'Evento no admitido')
        event = json_object(Path(os.environ['GITHUB_EVENT_PATH']).read_bytes())
        repository = os.environ['GITHUB_REPOSITORY']
        api = GitHub(repository, os.environ.get('GITHUB_API_TOKEN', ''))
        message = collect_message(api, event, repository, os.environ['GITHUB_SHA'],
                                  os.environ.get('DSS_CI_TRUSTED_SHA', ''))
        result['status'] = 'ready' if message else 'no_security_block'
        if message:
            output(notice=b64encode(message.encode('utf-8')).decode('ascii'))
        return 0
    except ControlError as error:
        result['reason'] = str(error)
        return 1
    except (OSError, HTTPException, ValueError, TypeError, KeyError, AttributeError) as error:
        result['reason'] = type(error).__name__
        return 1
    finally:
        record('dss-telegram-preparation.json', result)


def deliver():
    encoded = os.environ.get('DSS_TELEGRAM_NOTICE', '')
    token = os.environ.get('TELEGRAM_BOT_TOKEN', '')
    chat = os.environ.get('TELEGRAM_CHAT_ID', '')
    try:
        require(0 < len(encoded) <= 4 * MAX_MESSAGE, 'Tamaño de resumen inválido')
        message = b64decode(encoded, validate=True).decode('utf-8')
        require(message.startswith('DSS · Integración bloqueada\n') and message_size(message) <= MAX_MESSAGE
                and not PRIVATE_DATA.search(message) and (not token or token not in message), 'Resumen no autorizado')
        result = send_message(message, token, chat)
    except (Base64Error, UnicodeError, ControlError):
        result = {'status': 'invalid_notice', 'attempts': 0}
    record('dss-telegram-delivery.json', result)
    return 0 if result['status'] == 'sent' else 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('step', choices=('prepare', 'deliver'))
    args = parser.parse_args()
    raise SystemExit(prepare() if args.step == 'prepare' else deliver())
