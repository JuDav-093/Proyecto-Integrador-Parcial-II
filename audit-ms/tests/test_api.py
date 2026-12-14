from datetime import datetime, timedelta, timezone
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
import httpx
import jwt
import pytest

from audit_service.config import Settings, get_settings
from audit_service.main import app
from audit_service.repository import EventConflict, get_session
from audit_service.security import get_auth_client
from test_validation import event_data


SUBJECT = str(uuid4())
AUTH_KEY = 'A' * 32
STEGO_KEY = 'S' * 32
CHECK_KEY = 'C' * 32


@pytest.fixture(scope='module')
def keys():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    return private, public


@pytest.fixture
def client(keys):
    private, public = keys
    config = Settings(auth_check_url='http://auth/internal', auth_check_credential=CHECK_KEY,
                      auth_credential=AUTH_KEY, stego_credential=STEGO_KEY,
                      jwt_issuer='auth-ms', jwt_audience='stego-ms', jwt_public_key=public)
    state = {'allowed': True, 'available': True, 'auth_checks': 0}
    received = []

    def auth_check(request):
        state['auth_checks'] += 1
        received.append(request)
        if not state['available']:
            raise httpx.ConnectError('fixture')
        return httpx.Response(200, json={
            'action': state.get('action', 'audit.read'), 'allowed': state['allowed'],
            'subject_id': state.get('subject', SUBJECT),
        })

    with httpx.Client(transport=httpx.MockTransport(auth_check)) as auth_client:
        app.dependency_overrides[get_settings] = lambda: config
        app.dependency_overrides[get_auth_client] = lambda: auth_client
        app.dependency_overrides[get_session] = lambda: object()
        try:
            yield TestClient(app), private, state, received
        finally:
            app.dependency_overrides.clear()


def token(private, **overrides):
    now = datetime.now(timezone.utc)
    payload = dict(sub=SUBJECT, exp=now + timedelta(minutes=5), iss='auth-ms',
                   aud='stego-ms', typ='access', tokenVersion=1)
    payload.update(overrides)
    return jwt.encode(payload, private, algorithm='RS256')


def post(http, event, key=AUTH_KEY):
    return http.post('/internal/audit/events', json=event, headers={
        'X-Service-Credential': key, 'X-Request-ID': event['correlation_id'],
    })


@pytest.mark.parametrize('key,expected', [('invalid', 401), (STEGO_KEY, 403), (CHECK_KEY, 401)])
def test_cannot_ingest_an_auth_event_as_another_service(client, key, expected):
    http, *_ = client
    assert post(http, event_data(), key).status_code == expected


def test_identity_and_duplicate_response(client, monkeypatch):
    http, *_ = client
    seen = set()

    def insert(session, service, event):
        assert service == 'auth'
        if seen and event.id not in seen:
            raise EventConflict
        created = event.id not in seen
        seen.add(event.id)
        return created

    monkeypatch.setattr('audit_service.main.insert_event', insert)
    event = event_data()
    first = post(http, event)
    assert first.status_code == 201 and not first.json()['duplicate']
    second = post(http, event)
    assert second.status_code == 200 and second.json()['duplicate']
    assert post(http, event_data()).status_code == 409
    assert post(http, event_data(service='stego')).status_code == 422


def test_request_id_must_match_and_size_is_bounded(client):
    http, *_ = client
    response = http.post('/internal/audit/events', json=event_data(), headers={
        'X-Service-Credential': AUTH_KEY, 'X-Request-ID': str(uuid4()),
    })
    assert response.status_code == 422
    assert http.post('/internal/audit/events', content=iter([b' ' * 3000, b' ' * 2000])).status_code == 413


def test_validation_does_not_echo_sensitive_input(client):
    http, *_ = client
    value = 'synthetic-sensitive-input'
    response = post(http, event_data(metadata={'Authorization': value}))
    assert response.status_code == 422
    assert value not in response.text


def test_wrong_jwt_algorithm_is_rejected(client):
    http, _, state, _ = client
    access_token = jwt.encode({'sub': SUBJECT}, 'H' * 32, algorithm='HS256')
    response = http.get('/api/audit/summary', headers={'Authorization': f'Bearer {access_token}'})
    assert response.status_code == 401
    assert state['auth_checks'] == 0


@pytest.mark.parametrize('override', [
    {'typ': 'refresh'}, {'aud': 'wrong'}, {'iss': 'wrong'}, {'sub': 'invalid'},
    {'exp': 1}, {'tokenVersion': '1'}, {'exp': None},
])
def test_invalid_token_does_not_reach_auth(client, override):
    http, private, state, _ = client
    response = http.get('/api/audit/summary', headers={'Authorization': f'Bearer {token(private, **override)}'})
    assert response.status_code == 401
    assert state['auth_checks'] == 0


def test_admin_permissions_are_reevaluated_and_fail_closed(client, monkeypatch):
    http, private, state, calls = client
    monkeypatch.setattr('audit_service.main.summarize', lambda *_: {
        'total': 0, 'by_service': {}, 'by_type': {}, 'by_status': {}, 'by_severity': {},
    })
    request_id = str(uuid4())
    headers = {'Authorization': f'Bearer {token(private)}', 'X-Request-ID': request_id}
    assert http.get('/api/audit/summary').status_code == 401
    assert http.get('/api/audit/summary', headers=headers).status_code == 200
    assert calls[-1].headers['x-request-id'] == request_id
    assert calls[-1].headers['x-service-credential'] == CHECK_KEY
    assert http.get('/api/audit/events/invalid-id', headers=headers).status_code == 422
    for query in ('limit=101', 'offset=-1', 'unknown=true',
                  'from_date=2026-12-06T00:00:00Z&to_date=2026-12-05T00:00:00Z'):
        assert http.get(f'/api/audit/events?{query}', headers=headers).status_code == 422
    state['allowed'] = False
    assert http.get('/api/audit/summary', headers=headers).status_code == 403
    state['available'] = False
    assert http.get('/api/audit/summary', headers=headers).status_code == 503


def test_admin_rejects_mismatched_subject_or_action(client):
    http, private, state, _ = client
    headers = {'Authorization': f'Bearer {token(private)}'}
    state['subject'] = str(uuid4())
    assert http.get('/api/audit/summary', headers=headers).status_code == 503
    state.update(subject=SUBJECT, action='steganography.analyze')
    assert http.get('/api/audit/summary', headers=headers).status_code == 503
