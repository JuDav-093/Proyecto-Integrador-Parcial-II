from functools import lru_cache
from pathlib import Path
import os

from pydantic import BaseModel, HttpUrl, SecretStr, field_validator, model_validator
from sqlalchemy import URL


class Settings(BaseModel):
    auth_check_url: HttpUrl
    auth_check_credential: SecretStr
    auth_credential: SecretStr
    stego_credential: SecretStr
    jwt_issuer: str
    jwt_audience: str
    jwt_public_key: str

    @field_validator('auth_check_credential', 'auth_credential', 'stego_credential')
    @classmethod
    def validate_credential(cls, value: SecretStr):
        credential = value.get_secret_value()
        if len(credential) < 32 or not credential.isascii() or not credential.isalnum():
            raise ValueError('Use at least 32 ASCII alphanumeric characters')
        return value

    @model_validator(mode='after')
    def distinct_credentials(self):
        credentials = (self.auth_check_credential, self.auth_credential, self.stego_credential)
        if len(set(credentials)) != len(credentials):
            raise ValueError('Service credentials must be distinct')
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings(
        auth_check_url=os.environ['AUDIT_AUTH_CHECK_URL'],
        auth_check_credential=os.environ['AUDIT_AUTH_CHECK_CREDENTIAL'],
        auth_credential=os.environ['AUDIT_AUTH_CREDENTIAL'],
        stego_credential=os.environ['AUDIT_STEGO_CREDENTIAL'],
        jwt_issuer=os.environ['JWT_ISSUER'],
        jwt_audience=os.environ['JWT_AUDIENCE'],
        jwt_public_key=Path(os.environ['JWT_PUBLIC_KEY_PATH']).read_text(encoding='ascii'),
    )


def database_url(*, migration: bool = False) -> URL:
    username = os.environ['AUDIT_DB_MIGRATION_USER'] if migration else 'audit_app'
    password_name = 'AUDIT_DB_MIGRATION_PASSWORD' if migration else 'AUDIT_DB_APP_PASSWORD'
    return URL.create(
        'postgresql+psycopg', username=username, password=os.environ[password_name],
        host=os.environ.get('AUDIT_DB_HOST', 'audit-db'),
        port=int(os.environ.get('AUDIT_DB_PORT', 5432)), database='audit_db',
    )
