from datetime import datetime, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

from audit_service.schemas import EventInput, EventQuery


def event_data(**overrides):
    return {
        'id': str(uuid4()), 'event_type': 'LOGIN_SUCCESS', 'severity': 'info',
        'status': 'success', 'correlation_id': str(uuid4()),
        'occurred_at': datetime.now(timezone.utc).isoformat(), **overrides,
    }


def test_event_uses_only_declared_metadata():
    event = EventInput.model_validate(event_data(metadata={'role_id': str(uuid4())}))
    assert set(event.metadata.model_dump(exclude_none=True)) == {'role_id'}


@pytest.mark.parametrize('override', [
    {'service': 'stego'}, {'event_type': 'UNKNOWN'}, {'severity': 'high'},
    {'status': 'anything'}, {'id': 'invalid'}, {'resource_id': 'free text'},
    {'metadata': {'password': 'fixture'}}, {'metadata': {'authorization': 'fixture'}},
    {'metadata': {'reason': 'untrusted\r\ntext'}}, {'occurred_at': '2026-12-06T10:00:00'},
])
def test_unsafe_or_invalid_event_is_rejected(override):
    with pytest.raises(ValidationError):
        EventInput.model_validate(event_data(**override))


def test_missing_required_field():
    data = event_data()
    del data['correlation_id']
    with pytest.raises(ValidationError):
        EventInput.model_validate(data)


@pytest.mark.parametrize('kwargs', [
    {'limit': 0}, {'limit': 101}, {'offset': -1}, {'offset': 10001},
    {'service': 'unknown'}, {'correlation_id': 'invalid'}, {'undeclared': 'value'},
    {'from_date': '2026-12-06T00:00:00Z', 'to_date': '2026-12-05T00:00:00Z'},
])
def test_invalid_query_is_rejected(kwargs):
    with pytest.raises(ValidationError):
        EventQuery(**kwargs)
