from contextlib import asynccontextmanager
import logging
from typing import Annotated
from uuid import UUID, uuid4

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.datastructures import Headers, MutableHeaders

from .config import get_settings
from .repository import (
    EventConflict, events, find_event, get_engine, get_session, insert_event, list_events, summarize,
)
from .schemas import (
    SERVICE_EVENTS, ErrorDetail, EventFilters, EventInput, EventPage, EventQuery, EventReceipt,
    EventRecord, EventSummary, Service,
)
from .security import identify_service, require_admin


logger = logging.getLogger('uvicorn.error')
MAX_EVENT_BYTES = 4096
INGEST_PATH = '/internal/audit/events'
DbSession = Annotated[Session, Depends(get_session)]
Source = Annotated[Service, Depends(identify_service)]
ERROR_RESPONSE = {'model': ErrorDetail}


class RequestBoundary:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        try:
            request_id = str(UUID(headers.get('x-request-id', '')))
        except ValueError:
            request_id = str(uuid4())
        scope.setdefault('state', {})['request_id'] = request_id

        async def send_with_id(message):
            if message['type'] == 'http.response.start':
                MutableHeaders(scope=message)['X-Request-ID'] = request_id
            await send(message)

        if scope['method'] == 'POST' and scope['path'] in (INGEST_PATH, INGEST_PATH + '/'):
            body = bytearray()
            while True:
                message = await receive()
                if message['type'] == 'http.disconnect':
                    return
                chunk = message.get('body', b'')
                if len(body) + len(chunk) > MAX_EVENT_BYTES:
                    response = JSONResponse({'detail': 'Event exceeds 4096 bytes'}, status_code=413)
                    await response(scope, receive, send_with_id)
                    return
                body.extend(chunk)
                if not message.get('more_body'):
                    break

            async def receive_body():
                nonlocal body
                if body is None:
                    return await receive()
                message = {'type': 'http.request', 'body': bytes(body), 'more_body': False}
                body = None
                return message

            await self.app(scope, receive_body, send_with_id)
            return
        await self.app(scope, receive, send_with_id)


@asynccontextmanager
async def lifespan(application):
    get_settings()
    engine = get_engine()
    with httpx.Client(timeout=2.0, trust_env=False, follow_redirects=False) as client:
        application.state.auth_client = client
        try:
            yield
        finally:
            engine.dispose()


app = FastAPI(title='AUDIT API', version='1.0.0', lifespan=lifespan,
              openapi_url=None, docs_url=None, redoc_url=None,
              description='Security event ingestion and administrator queries.',
              redirect_slashes=False)
app.add_middleware(RequestBoundary)


@app.exception_handler(RequestValidationError)
async def invalid_request(request: Request, exc: RequestValidationError):
    # Pydantic error inputs may contain credentials supplied by mistake.
    return JSONResponse({'detail': 'Invalid request'}, status_code=422)


@app.exception_handler(SQLAlchemyError)
async def unavailable_database(request: Request, exc: SQLAlchemyError):
    logger.warning('audit_database_error request_id=%s error_type=%s',
                   request.state.request_id, type(exc).__name__)
    return JSONResponse({'detail': 'Audit database unavailable'}, status_code=503)


@app.post(INGEST_PATH, status_code=201, response_model=EventReceipt,
          responses={200: {'model': EventReceipt}, **dict.fromkeys((401, 403, 409, 413, 422, 503), ERROR_RESPONSE)})
def ingest(event: EventInput, service: Source, session: DbSession, response: Response,
           request_id: Annotated[UUID, Header(alias='X-Request-ID')]):
    if event.event_type not in SERVICE_EVENTS[service]:
        raise HTTPException(403, 'Event type is unavailable to this service')
    if event.correlation_id != request_id:
        raise HTTPException(422, 'X-Request-ID must match correlation_id')
    try:
        inserted = insert_event(session, service, event)
    except EventConflict:
        raise HTTPException(409, 'Event ID already exists') from None
    if not inserted:
        response.status_code = 200
    logger.info('audit_event_received request_id=%s event_id=%s service=%s duplicate=%s',
                request_id, event.id, service, not inserted)
    return EventReceipt(id=event.id, duplicate=not inserted)


ADMIN = [Depends(require_admin)]
ADMIN_RESPONSES = dict.fromkeys((401, 403, 422, 503), ERROR_RESPONSE)


@app.get('/api/audit/openapi.json', dependencies=ADMIN, include_in_schema=False)
def openapi_contract():
    return app.openapi()


@app.get('/api/audit/events', response_model=EventPage, dependencies=ADMIN, responses=ADMIN_RESPONSES)
def get_events(query: Annotated[EventQuery, Query()], session: DbSession):
    return list_events(session, query)


@app.get('/api/audit/events/{id}', response_model=EventRecord, dependencies=ADMIN,
         responses={**ADMIN_RESPONSES, 404: ERROR_RESPONSE})
def get_event(id: UUID, session: DbSession):
    event = find_event(session, id)
    if event is None:
        raise HTTPException(404, 'Event not found')
    return event


@app.get('/api/audit/summary', response_model=EventSummary, dependencies=ADMIN, responses=ADMIN_RESPONSES)
def get_summary(filters: Annotated[EventFilters, Query()], session: DbSession):
    return summarize(session, filters)


@app.get('/health', responses={503: ERROR_RESPONSE})
def health(session: DbSession):
    session.execute(select(events.c.id).limit(1))
    return {'status': 'ok', 'service': 'audit'}
