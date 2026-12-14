from hmac import compare_digest
from typing import Annotated
from uuid import UUID

import httpx
import jwt
from fastapi import Depends, HTTPException, Request, Security
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer

from .config import Settings, get_settings
from .schemas import Service


service_key = APIKeyHeader(name='X-Service-Credential', auto_error=False)
bearer = HTTPBearer(auto_error=False)
SettingsDep = Annotated[Settings, Depends(get_settings)]


def identify_service(settings: SettingsDep, credential: Annotated[str | None, Security(service_key)]):
    if not credential or not credential.isascii():
        raise HTTPException(401, 'Invalid service credential')
    for identity, expected in ((Service.AUTH, settings.auth_credential),
                               (Service.STEGO, settings.stego_credential)):
        if compare_digest(credential, expected.get_secret_value()):
            return identity
    raise HTTPException(401, 'Invalid service credential')


def get_auth_client(request: Request) -> httpx.Client:
    return request.app.state.auth_client


def require_admin(request: Request, settings: SettingsDep,
                  credentials: Annotated[HTTPAuthorizationCredentials | None, Security(bearer)],
                  client: Annotated[httpx.Client, Depends(get_auth_client)]):
    try:
        if credentials is None:
            raise ValueError
        token = credentials.credentials
        claims = jwt.decode(
            token, settings.jwt_public_key, algorithms=['RS256'],
            issuer=settings.jwt_issuer, audience=settings.jwt_audience,
            options={'require': ['sub', 'exp', 'iss', 'aud', 'typ', 'tokenVersion']},
        )
        subject = UUID(claims['sub'])
        if claims['typ'] != 'access' or type(claims['tokenVersion']) is not int:
            raise ValueError
    except (jwt.InvalidTokenError, ValueError, TypeError):
        raise HTTPException(401, 'Invalid access token', headers={'WWW-Authenticate': 'Bearer'}) from None

    action = 'audit.read'
    try:
        response = client.post(
            str(settings.auth_check_url),
            headers={'X-Service-Credential': settings.auth_check_credential.get_secret_value(),
                     'X-Request-ID': request.state.request_id},
            json={'subject_token': token, 'action': action},
        )
        response.raise_for_status()
        decision = response.json()
        if not isinstance(decision, dict) or decision.get('action') != action:
            raise ValueError
        allowed = decision.get('allowed')
        if type(allowed) is not bool or (allowed and decision.get('subject_id') != str(subject)):
            raise ValueError
    except (httpx.HTTPError, ValueError):
        raise HTTPException(503, 'Authorization service unavailable') from None
    if not allowed:
        raise HTTPException(403, 'Administrator permission required')
