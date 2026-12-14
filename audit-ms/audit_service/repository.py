from collections import Counter
from functools import lru_cache
from uuid import UUID

from sqlalchemy import (
    Column, DateTime, MetaData, String, Table, Uuid, create_engine, func, select,
)
from sqlalchemy.dialects.postgresql import JSONB, insert
from sqlalchemy.orm import Session

from .config import database_url
from .schemas import EventFilters, EventInput, EventPage, EventQuery, EventSummary, Service


events = Table(
    'audit_events', MetaData(),
    Column('id', Uuid, primary_key=True),
    Column('service', String(8), nullable=False),
    Column('event_type', String(32), nullable=False),
    Column('user_id', Uuid),
    Column('resource_id', Uuid),
    Column('severity', String(8), nullable=False),
    Column('status', String(8), nullable=False),
    Column('correlation_id', Uuid, nullable=False),
    Column('metadata', JSONB, nullable=False),
    Column('occurred_at', DateTime(timezone=True), nullable=False),
    Column('created_at', DateTime(timezone=True), server_default=func.now(), nullable=False),
)


class EventConflict(Exception):
    pass


@lru_cache
def get_engine():
    return create_engine(
        database_url(), pool_pre_ping=True, pool_size=5, max_overflow=2, pool_timeout=2,
        hide_parameters=True, connect_args={'connect_timeout': 2, 'options': '-c statement_timeout=2500'},
    )


def get_session():
    with Session(get_engine()) as session:
        yield session


def find_event(session: Session, event_id: UUID):
    return session.execute(select(events).where(events.c.id == event_id)).mappings().one_or_none()


def insert_event(session: Session, service: Service, event: EventInput) -> bool:
    values = event.model_dump()
    values['metadata'] = event.metadata.model_dump(mode='json', exclude_none=True)
    values['service'] = service.value
    statement = insert(events).values(**values).on_conflict_do_nothing(index_elements=['id'])
    with session.begin():
        inserted = session.execute(statement.returning(events.c.id)).scalar_one_or_none()
        if inserted is not None:
            return True
        stored = find_event(session, event.id)
        if stored is None or any(stored[key] != value for key, value in values.items()):
            raise EventConflict
    return False


def conditions(filters: EventFilters):
    terms = [
        events.c[key] == value
        for key, value in filters.model_dump(exclude_none=True, exclude={'limit', 'offset', 'from_date', 'to_date'}).items()
    ]
    if filters.from_date is not None:
        terms.append(events.c.occurred_at >= filters.from_date)
    if filters.to_date is not None:
        terms.append(events.c.occurred_at <= filters.to_date)
    return terms


def list_events(session: Session, query: EventQuery):
    statement = (select(events).where(*conditions(query))
                 .order_by(events.c.occurred_at.desc(), events.c.id.desc())
                 .offset(query.offset).limit(query.limit + 1))
    rows = session.execute(statement).mappings().all()
    return EventPage(items=rows[:query.limit], limit=query.limit, offset=query.offset,
                     has_more=len(rows) > query.limit)


def summarize(session: Session, filters: EventFilters):
    dimensions = (events.c.service, events.c.event_type, events.c.severity, events.c.status)
    statement = select(*dimensions, func.count()).where(*conditions(filters)).group_by(*dimensions)
    counts = [Counter() for _ in dimensions]
    total = 0
    for *values, count in session.execute(statement):
        total += count
        for counter, value in zip(counts, values, strict=True):
            counter[value] += count
    return EventSummary(total=total, by_service=counts[0], by_type=counts[1],
                        by_severity=counts[2], by_status=counts[3])
