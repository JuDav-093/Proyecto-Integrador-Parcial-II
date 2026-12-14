from enum import StrEnum
from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator


class Service(StrEnum):
    AUTH = 'auth'
    STEGO = 'stego'


class Severity(StrEnum):
    INFO = 'info'
    WARNING = 'warning'
    ERROR = 'error'
    CRITICAL = 'critical'


class Status(StrEnum):
    SUCCESS = 'success'
    DENIED = 'denied'
    FAILURE = 'failure'
    STARTED = 'started'


class EventType(StrEnum):
    LOGIN_SUCCESS = 'LOGIN_SUCCESS'
    LOGIN_FAILED = 'LOGIN_FAILED'
    USER_CREATED = 'USER_CREATED'
    USER_UPDATED = 'USER_UPDATED'
    ROLE_ASSIGNED = 'ROLE_ASSIGNED'
    ROLE_REVOKED = 'ROLE_REVOKED'
    ACCESS_DENIED = 'ACCESS_DENIED'
    TOKEN_REJECTED = 'TOKEN_REJECTED'
    SERVICE_AUTH_FAILED = 'SERVICE_AUTH_FAILED'
    AUTHORIZATION_GRANTED = 'AUTHORIZATION_GRANTED'
    FILE_RECEIVED = 'FILE_RECEIVED'
    FILE_REJECTED = 'FILE_REJECTED'
    ANALYSIS_STARTED = 'ANALYSIS_STARTED'
    ANALYSIS_COMPLETED = 'ANALYSIS_COMPLETED'
    STEGANOGRAPHY_DETECTED = 'STEGANOGRAPHY_DETECTED'
    FILE_QUARANTINED = 'FILE_QUARANTINED'
    AUTH_SERVICE_UNAVAILABLE = 'AUTH_SERVICE_UNAVAILABLE'
    ANALYSIS_FAILED = 'ANALYSIS_FAILED'
    QUARANTINE_FAILED = 'QUARANTINE_FAILED'


SERVICE_EVENTS = {
    Service.AUTH: {
        EventType.LOGIN_SUCCESS, EventType.LOGIN_FAILED, EventType.USER_CREATED,
        EventType.USER_UPDATED, EventType.ROLE_ASSIGNED, EventType.ROLE_REVOKED,
        EventType.ACCESS_DENIED, EventType.TOKEN_REJECTED, EventType.SERVICE_AUTH_FAILED,
        EventType.AUTHORIZATION_GRANTED,
    },
    Service.STEGO: {
        EventType.FILE_RECEIVED, EventType.FILE_REJECTED, EventType.ANALYSIS_STARTED,
        EventType.ANALYSIS_COMPLETED, EventType.STEGANOGRAPHY_DETECTED,
        EventType.FILE_QUARANTINED, EventType.ACCESS_DENIED, EventType.TOKEN_REJECTED,
        EventType.AUTH_SERVICE_UNAVAILABLE, EventType.ANALYSIS_FAILED,
        EventType.QUARANTINE_FAILED,
    },
}


class EventMetadata(BaseModel):
    model_config = ConfigDict(extra='forbid')

    actor_id: UUID | None = None
    role_id: UUID | None = None
    action: Literal['steganography.analyze', 'steganography.view_result',
                    'steganography.results.view', 'audit.read'] | None = None
    reason: Literal['invalid_credentials', 'invalid_token', 'missing_token',
                    'insufficient_permissions', 'not_owner', 'invalid_image',
                    'invalid_service_credential', 'user_inactive', 'session_revoked',
                    'auth_unavailable', 'analysis_error', 'storage_error',
                    'quarantine_error'] | None = None
    outcome: Literal['sin_indicios', 'sospechoso', 'no_concluyente', 'con_error'] | None = None


class EventInput(BaseModel):
    model_config = ConfigDict(extra='forbid')

    id: UUID
    event_type: EventType
    user_id: UUID | None = None
    resource_id: UUID | None = None
    severity: Severity
    status: Status
    correlation_id: UUID
    metadata: EventMetadata = Field(default_factory=EventMetadata)
    occurred_at: AwareDatetime


class EventRecord(EventInput):
    service: Service
    created_at: AwareDatetime


class EventReceipt(BaseModel):
    id: UUID
    duplicate: bool


class ErrorDetail(BaseModel):
    detail: str


class EventFilters(BaseModel):
    model_config = ConfigDict(extra='forbid')

    service: Service | None = None
    event_type: EventType | None = None
    severity: Severity | None = None
    user_id: UUID | None = None
    status: Status | None = None
    correlation_id: UUID | None = None
    from_date: AwareDatetime | None = None
    to_date: AwareDatetime | None = None

    @model_validator(mode='after')
    def validate_date_range(self):
        if self.from_date and self.to_date and self.from_date > self.to_date:
            raise ValueError('from_date must precede or equal to_date')
        return self


class EventQuery(EventFilters):
    limit: int = Field(50, ge=1, le=100)
    offset: int = Field(0, ge=0, le=10000)


class EventPage(BaseModel):
    items: list[EventRecord]
    limit: int
    offset: int
    has_more: bool


class EventSummary(BaseModel):
    total: int
    by_service: dict[Service, int]
    by_type: dict[EventType, int]
    by_severity: dict[Severity, int]
    by_status: dict[Status, int]
