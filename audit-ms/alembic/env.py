from alembic import context
from sqlalchemy import create_engine
from sqlalchemy.pool import NullPool

from audit_service.config import database_url


def migrate(connection=None):
    options = {'connection': connection} if connection else {
        'url': database_url(migration=True), 'literal_binds': True,
    }
    context.configure(**options)
    with context.begin_transaction():
        context.run_migrations()


if context.is_offline_mode():
    migrate()
else:
    engine = create_engine(database_url(migration=True), poolclass=NullPool, hide_parameters=True)
    with engine.connect() as connection:
        migrate(connection)
    engine.dispose()
