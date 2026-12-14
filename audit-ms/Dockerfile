FROM python:3.13.13-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN groupadd --system audit && useradd --system --gid audit audit

FROM base AS test
ENV PYTEST_ADDOPTS="-o cache_dir=/tmp/audit-pytest-cache"
COPY requirements-test.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements-test.txt
COPY audit_service/ ./audit_service/
COPY pytest.ini .
COPY tests/ ./tests/
USER audit
CMD ["python", "-m", "pytest"]

FROM base AS runtime
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt
COPY alembic.ini .
COPY alembic/ ./alembic/
COPY audit_service/ ./audit_service/
USER audit
EXPOSE 8000
CMD ["uvicorn", "audit_service.main:app", "--host", "0.0.0.0", "--no-access-log", "--no-proxy-headers"]
