from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from sqlalchemy import delete, insert, select, text, update
from sqlalchemy.exc import IntegrityError, ProgrammingError
from sqlalchemy.orm import Session

from audit_service.repository import (
    EventConflict, events, find_event, get_engine, insert_event, list_events, summarize,
)
from audit_service.schemas import EventFilters, EventInput, EventQuery, Service
from test_validation import event_data


pytestmark = pytest.mark.postgres


@pytest.fixture
def session():
    with Session(get_engine()) as db:
        yield db


def test_migration_and_runtime_privileges(session):
    assert session.scalar(text('SELECT current_user')) == 'audit_app'
    assert session.scalar(text("SELECT has_table_privilege('alembic_version', 'SELECT')")) is False
    for statement in (update(events).values(status='success'), delete(events), text('TRUNCATE audit_events'),
                      text('CREATE TABLE runtime_cannot_create (id integer)')):
        with pytest.raises(ProgrammingError, match='permission denied'):
            session.execute(statement)
        session.rollback()


def test_postgres_idempotency_order_pagination_and_summary(session):
    correlation = uuid4()
    subject = uuid4()
    now = datetime.now(timezone.utc)
    first = EventInput.model_validate(event_data(
        user_id=subject, correlation_id=correlation, occurred_at=now - timedelta(seconds=1),
    ))
    second = EventInput.model_validate(event_data(
        user_id=subject, correlation_id=correlation, occurred_at=now,
        event_type='ACCESS_DENIED', status='denied', severity='warning',
    ))
    assert insert_event(session, Service.AUTH, first)
    assert not insert_event(session, Service.AUTH, first)
    assert insert_event(session, Service.STEGO, second)
    with pytest.raises(EventConflict):
        insert_event(session, Service.AUTH, second)
    with pytest.raises(EventConflict):
        insert_event(session, Service.AUTH, first.model_copy(update={'user_id': uuid4()}))

    with Session(session.bind) as reader:
        assert find_event(reader, second.id)['created_at'].tzinfo is not None
        assert find_event(reader, uuid4()) is None
        page = list_events(reader, EventQuery(correlation_id=correlation, limit=1))
        assert [item.id for item in page.items] == [second.id] and page.has_more
        page = list_events(reader, EventQuery(correlation_id=correlation, offset=1, limit=1))
        assert [item.id for item in page.items] == [first.id] and not page.has_more
        filters = dict(correlation_id=correlation, service='stego', user_id=subject, severity='warning',
                       status='denied', event_type='ACCESS_DENIED', from_date=now, to_date=now)
        assert [item.id for item in list_events(reader, EventQuery(**filters)).items] == [second.id]
        assert summarize(reader, EventFilters(**filters)).by_status == {'denied': 1}
        summary = summarize(reader, EventFilters(correlation_id=correlation))
        assert summary.total == 2
        assert summary.by_service == {'auth': 1, 'stego': 1}
        assert summary.by_severity == {'warning': 1, 'info': 1}
        assert summary.by_type == {'LOGIN_SUCCESS': 1, 'ACCESS_DENIED': 1}


@pytest.mark.parametrize('field,value', [
    ('service', 'audit'), ('severity', 'high'), ('status', 'pending'),
    ('event_type', 'FILE_RECEIVED'), ('metadata', ['invalid']), ('correlation_id', None),
])
def test_database_enforces_integrity(session, field, value):
    event = EventInput.model_validate(event_data())
    values = {**event.model_dump(), 'service': 'auth'}
    values[field] = value
    with pytest.raises(IntegrityError):
        session.execute(insert(events).values(**values))
    session.rollback()
    assert session.scalar(select(events.c.id).where(events.c.id == event.id)) is None
