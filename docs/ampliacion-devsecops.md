# Ampliación DevSecOps del Proyecto Integrador DSS

El primer parcial entregó AUTH y STEGO con sus propias bases PostgreSQL y autorización dinámica mediante REST. La ampliación conecta ambos servicios a AUDIT y publica sus APIs mediante Nginx. Los [diagramas](arquitectura-ampliada.md) muestran las redes y los flujos implementados.

## Arranque local en Windows y Linux

Se requiere Docker Compose v2 o posterior y Node.js 22 o posterior para generar la configuración y ejecutar la prueba integral.

```bash
node scripts/init-compose-env.js
docker compose up -d --build
docker compose ps -a
docker compose exec -T api-gateway nginx -t
```

El asistente de configuración crea un `.env` con secretos aleatorios y un par RSA local en `.local-keys/`. Si el puerto 8080 está ocupado, usa `node scripts/init-compose-env.js 18080` para un entorno nuevo o cambia `GATEWAY_PORT` en el `.env` existente. En Linux, AUTH ejecuta como UID 1000 dentro del contenedor. El usuario que genera el archivo montado debe usar ese UID o concederle acceso de lectura a través de una ACL. La clave privada se monta únicamente en AUTH.

Con bases existentes, conserva el nombre de proyecto Compose y las credenciales con las que se inicializaron los volúmenes. La inicialización de PostgreSQL aplica las variables de creación al iniciar un volumen vacío. Los volúmenes históricos de AUTH y STEGO y los de almacenamiento conservan sus nombres lógicos.

Para una demostración aislada, crea un proyecto distinto y carga el seed histórico solo en su base de prueba. El seed contiene usuarios de demostración con contraseñas conocidas. Usa el procedimiento de aprovisionamiento de tu entorno para cuentas reales.

```bash
docker compose -p dss-audit-demo up -d --build --wait
docker compose -p dss-audit-demo exec -T auth-ms node dist/database/seed.js
```

Comprueba `http://127.0.0.1:8080/api/v1/health` y `http://127.0.0.1:8080/health` para AUTH y STEGO. Consulta la salud interna de AUDIT con `docker compose ps`. Para acceso directo a los servicios HTTP desde el equipo de desarrollo, añade `-f docker-compose.yml -f docker-compose.dev.yml`.

El puerto de Nginx se vincula a loopback y HTTP se usa para la demostración local. Usa HTTPS en el acceso externo y TLS para REST entre servicios cuando el entorno salga del equipo de demostración.

## Contenedores y puertos

| Servicio | Responsabilidad | Puerto interno | Publicación predeterminada |
| --- | --- | --- | --- |
| `api-gateway` | Proxy Nginx 1.30.8 y límites HTTP | 8080 | `127.0.0.1:8080` configurable |
| `auth-ms` | Usuarios, roles, Argon2id, JWT y decisiones RBAC | 3001 | Interno |
| `stego-ms` | Análisis LSB, validación de imágenes, cuarentena y resultados | 4000 | Interno |
| `audit-service` | API FastAPI de recepción y consulta | 8000 | Interno |
| `auth-db` | PostgreSQL 16.16 para `user_db` | 5432 | Interno |
| `stego-db` | PostgreSQL 16.16 para `stego_db` | 5432 | Interno |
| `audit-db` | PostgreSQL 16.16 para `audit_db` | 5432 | Interno |
| `audit-migrate` | Aplica Alembic y termina | — | — |

Cada PostgreSQL tiene su propia red interna. El gateway comparte la red REST con los servicios de negocio. STEGO aplica su migración SQL al iniciar. AUTH conserva la sincronización de esquemas de TypeORM del primer parcial y su seed explícito. Para revisar o aplicar una migración:

```bash
docker compose run --rm audit-migrate alembic current
docker compose run --rm audit-migrate alembic upgrade head
docker compose exec -T stego-ms node src/database/migrate.js
```

El inicializador de `audit-db` crea `audit_bootstrap`, `audit_migrator` y `audit_app`. El migrador administra el esquema. La identidad de ejecución tiene conexión, uso del esquema, SELECT e INSERT sobre las columnas de entrada de `audit_events`. PostgreSQL genera `created_at`. Los roles de infraestructura y el propietario del esquema conservan sus facultades administrativas.

## Configuración

| Variable de Compose | Uso |
| --- | --- |
| `AUTH_DB_DATABASE`, `AUTH_DB_USERNAME`, `AUTH_DB_PASSWORD` | Base y credenciales de AUTH. El nombre de base por defecto es `user_db`. |
| `STEGO_DB_NAME`, `STEGO_DB_USER`, `STEGO_DB_PASSWORD` | Base y credenciales de STEGO. El nombre de base por defecto es `stego_db`. |
| `JWT_PRIVATE_KEY_FILE`, `JWT_PUBLIC_KEY_FILE` | Archivos PEM montados en los servicios según su responsabilidad. |
| `JWT_ISSUER`, `JWT_AUDIENCE` | Contrato compartido de JWT. Valores locales `auth-ms` y `stego-ms`. |
| `AUTH_SERVICE_CREDENTIAL` | Solo STEGO → AUTH para autorización de esteganografía. |
| `AUDIT_AUTH_CHECK_CREDENTIAL` | Solo AUDIT → AUTH para `audit.read`. |
| `AUDIT_AUTH_CREDENTIAL` | Identidad AUTH → AUDIT. |
| `AUDIT_STEGO_CREDENTIAL` | Identidad STEGO → AUDIT. |
| `AUDIT_DB_OWNER_PASSWORD`, `AUDIT_DB_MIGRATION_PASSWORD`, `AUDIT_DB_APP_PASSWORD` | Credenciales distintas de arranque, migración y ejecución para `audit_db`. |
| `GATEWAY_PORT` | Puerto publicado en loopback. Predeterminado 8080. |

Las cuatro credenciales REST se configuran con valores independientes. AUDIT requiere secretos alfanuméricos ASCII de al menos 32 caracteres. Para ejecución directa, AUTH y STEGO usan `AUDIT_EVENTS_URL` y `AUDIT_EMIT_CREDENTIAL` para emitir. AUDIT usa `AUDIT_AUTH_CHECK_URL`, `JWT_PUBLIC_KEY_PATH`, `AUDIT_DB_HOST`, `AUDIT_DB_PORT` y las credenciales anteriores. Alembic recibe también `AUDIT_DB_MIGRATION_USER=audit_migrator`. Las plantillas y archivos versionados contienen nombres y valores de configuración públicos.

## Gateway y contratos HTTP

Nginx conserva `/api/v1/auth/login`, `/api/v1/auth/me`, `/api/v1/auth/logout`, las rutas existentes de usuarios y roles, `/api/steganography/analyze` y `/api/steganography/results/{id}`. La lista de rutas permite las dos comprobaciones de salud existentes `/api/v1/health` y `/health` de STEGO. Los endpoints S2S y el almacenamiento quedan fuera de esa lista.

Nginx reenvía `Authorization` y genera un UUID en `X-Request-ID` para cada petición externa. Los servicios validan el formato antes de propagar el valor, y las respuestas y los logs permiten buscar la correlación. Las credenciales internas entran por cabeceras separadas y se eliminan al reenviar peticiones externas.

El límite general es 1 MiB de cuerpo y el de análisis es 5 MiB más 128 KiB de margen multipart. Multer mantiene el límite de **5 MiB por imagen**, PNG o BMP, y la validación interna mantiene 4096 × 4096. El proxy aplica 15 solicitudes por segundo por IP con ráfaga 30, y 5 inicios de sesión por minuto por IP con ráfaga 4. El timeout de conexión es de 2 s y el de lectura es de 10 s, con 60 s para análisis. Los fallos de conexión y timeout del proxy se devuelven como 503. El log de acceso registra UUID, método, estado y duración.

| Método y ruta de AUDIT | Acceso | Detalle |
| --- | --- | --- |
| `POST /internal/audit/events` | S2S interno | 201 al insertar, 200 ante un reenvío idéntico, 409 para UUID en conflicto. |
| `GET /api/audit/events` | ADMIN | Lista ordenada por fecha de origen e ID descendentes. |
| `GET /api/audit/events/{id}` | ADMIN | Evento por UUID, 404 si falta. |
| `GET /api/audit/summary` | ADMIN | Total y recuentos por servicio, tipo, severidad y resultado. |
| `GET /api/audit/openapi.json` | ADMIN | Contrato generado por FastAPI. Copia en el [repositorio](audit.openapi.json). |
| `GET /health` de AUDIT | Interno | Verifica lectura de la tabla migrada. |

Filtros de lista y resumen `service`, `event_type`, `severity`, `user_id`, `status`, `correlation_id`, `from_date` y `to_date`. Las dos fechas son límites inclusivos con zona horaria. La lista admite `limit` de 1 a 100, por defecto 50, y `offset` de 0 a 10000. `has_more` indica la existencia de otra página.

AUDIT valida RS256, firma, vencimiento, emisor, audiencia, tipo de token y formato de las claims de sesión. Consulta por REST un permiso `audit.read` en AUTH en cada solicitud y comprueba que la decisión autorizada coincide con el sujeto y la acción. AUTH compara `tokenVersion` con el valor actual y carga los roles activos. Un token inválido recibe 401, la falta de permiso recibe 403 y si AUTH está indisponible AUDIT responde 503.

## Datos y catálogo de eventos

`audit_events` conserva un UUID generado por el emisor, identidad S2S `auth` o `stego`, tipo, severidad, estado, UUID opcionales de usuario y recurso, UUID de correlación, JSONB y las fechas de origen y recepción con zona horaria. Las bases permanecen independientes. PostgreSQL aplica restricciones para la combinación de servicio y tipo, severidad, estado, objeto JSON y tamaño. Alembic crea los índices de fecha y filtros.

AUDIT deriva el servicio de `X-Service-Credential` con comparación de tiempo constante. La entrada permite hasta 4096 bytes, rechaza campos desconocidos y exige que el identificador del encabezado coincida con el del evento. Solo admite como metadatos UUID de actor y rol y valores enumerados de acción, motivo y resultado del análisis. Evita datos personales innecesarios y deja fuera contraseñas, hashes de contraseñas, JWT, credenciales, nombres de archivo, contenido de imágenes y cuerpos de solicitudes. La validación HTTP devuelve un error genérico al detectar entradas rechazadas.

| Origen | Tipo | Severidad / estado | Punto de emisión |
| --- | --- | --- | --- |
| AUTH | `LOGIN_SUCCESS` | info / success | Login con credenciales válidas. |
| AUTH | `LOGIN_FAILED` | warning / denied | Credenciales rechazadas para una solicitud de login válida. |
| AUTH | `USER_CREATED`, `USER_UPDATED` | info / success | Mutación de usuario completada por la API. |
| AUTH | `ROLE_ASSIGNED`, `ROLE_REVOKED` | info / success | Cambio confirmado de una asignación. |
| AUTH | `AUTHORIZATION_GRANTED` | info / success | AUTH concede permiso para una acción de STEGO. |
| AUTH | `SERVICE_AUTH_FAILED` | warning / denied | Credencial S2S ausente o incorrecta en AUTH. |
| AUTH y STEGO | `ACCESS_DENIED`, `TOKEN_REJECTED` | warning / denied | Decisión denegada, token inválido o revocado, control de acceso del servicio. |
| STEGO | `FILE_RECEIVED` | info / success | Multer completó la recepción de un archivo. |
| STEGO | `FILE_REJECTED` | warning / denied | El servicio rechaza la carga o la validación. |
| STEGO | `ANALYSIS_STARTED` | info / started | Inicio del análisis de una imagen validada. |
| STEGO | `ANALYSIS_COMPLETED` | info / success | Procesamiento y persistencia completados. |
| STEGO | `STEGANOGRAPHY_DETECTED` | warning / success | El motor clasificó indicios como sospechosos. |
| STEGO | `FILE_QUARANTINED` | warning / success | Movimiento confirmado a cuarentena. |
| STEGO | `AUTH_SERVICE_UNAVAILABLE`, `ANALYSIS_FAILED` | error / failure | La autorización está indisponible o el análisis falla, incluida la persistencia. |
| STEGO | `QUARANTINE_FAILED` | critical / failure | Falló un movimiento a cuarentena. |

Las severidades describen operaciones y seguridad en ejecución. VULNMINER calculará sus propias severidades en la etapa posterior.

## Indisponibilidad y recuperación

Cada servicio escribe primero un registro estructurado local y envía el evento en segundo plano. El envío tiene un límite de 750 ms y de 32 solicitudes simultáneas por proceso. El emisor registra `audit.delivery_failed` con ID, tipo, correlación y causa cuando la entrega falla. Una caída de AUDIT puede dejar cualquier evento sin centralizar. La operación de negocio mantiene sus controles. STEGO sigue exigiendo permiso activo de AUTH y persistencia del resultado antes de responder con éxito.

La política de esta etapa considera la entrega central de todo el catálogo de mejor esfuerzo. No hay eventos con persistencia central obligatoria ni cola de reintentos. Si se necesita reconciliar, conserva los logs de los productores y busca el ID en AUDIT. En AUTH, recupera el cuerpo de `audit.local` y elimina las etiquetas de log `event` y `service`. En STEGO, `event_id`, `analysis_id`, `result` y `ts` corresponden a `id`, `resource_id`, `status` y `occurred_at`. El estado de análisis local corresponde a `metadata.outcome`. Reconstruye únicamente los metadatos del esquema, conserva ID y sello temporal, y reenvía por el endpoint interno con la identidad de origen. Si se pierden los logs locales antes de reconciliar, la entrega pendiente puede perderse de forma definitiva. Las migraciones no sincronizan eventos pasados del primer parcial.

## Comandos de verificación

Para ejecutar una etapa completa con infraestructura aislada y reportes, usa por ejemplo `python scripts/run_checks.py --stage dev`. El [inventario y los comandos definitivos](automatizacion-pruebas.md) describen los tres perfiles.

```bash
npm ci --prefix ms-users-nestjs
npm ci --prefix stego-ms
npm run build --prefix ms-users-nestjs
npm run test:auth
npm run test:stego
npm run test:unit --prefix stego-ms -- --runInBand
npm run test:integration --prefix stego-ms -- --runInBand
npm run test:security --prefix stego-ms -- --runInBand
```

`npm test` de la raíz ejecuta únicamente STEGO. Los comandos anteriores se ejecutan desde la raíz en Linux y Windows. En PowerShell, usa `npm.cmd` si la política local restringe scripts de PowerShell. Para verificar sintaxis JS en Linux usa `find stego-ms/src -name '*.js' -exec node --check {} \;`. En PowerShell usa `Get-ChildItem stego-ms/src -Recurse -Filter *.js | ForEach-Object { node --check $_.FullName }`.

AUDIT usa Python 3.13 y archivos de dependencias con versiones y hashes fijados. Desde `audit-ms/`:

```bash
python -m venv .venv
# Linux
.venv/bin/python -m pip install --require-hashes -r requirements-test.txt
.venv/bin/python -m compileall -q audit_service alembic tests
.venv/bin/python -m pytest -q -m "not postgres"
# Windows
.venv\Scripts\python.exe -m pip install --require-hashes -r requirements-test.txt
.venv\Scripts\python.exe -m compileall -q audit_service alembic tests
.venv\Scripts\python.exe -m pytest -q -m "not postgres"
```

Las pruebas de PostgreSQL se ejecutan dentro de una red Docker en un proyecto dedicado. Las pruebas de AUDIT insertan datos de prueba de solo anexado.

```bash
docker compose -p dss-audit-demo -f docker-compose.yml -f docker-compose.test.yml run --build --rm auth-tests
docker compose -p dss-audit-demo -f docker-compose.yml -f docker-compose.test.yml run --build --rm stego-tests
docker compose -p dss-audit-demo -f docker-compose.yml -f docker-compose.test.yml run --build --rm audit-tests python -m pytest -q -m postgres
docker compose build auth-ms stego-ms audit-service
```

Para ejecutar la integración completa, carga el seed en el proyecto dedicado. Configura `DSS_TEST_PASSWORD` con la contraseña de las cuentas de demostración del seed, `DSS_TEST_PROJECT=dss-audit-demo` y `DSS_TEST_GATEWAY=http://127.0.0.1:8080` si necesitas indicar el puerto. En Linux usa `export NOMBRE=valor`. En PowerShell usa `$env:NOMBRE = 'valor'`. Define también `DSS_TEST_OUTAGE=1` para ejercitar parada, fallo seguro y recuperación de AUTH y AUDIT. La prueba asigna brevemente ADMIN al usuario de demostración y revoca esa asignación al terminar.

```bash
node --test scripts/test-stack.js
```

## Continuidad del proyecto

Los directorios `ms-users-nestjs`, `stego-ms` y `audit-ms` conservan manifiestos separados y sus Dockerfiles. El flujo de ramas previsto es `feature/* → dev → test → main`. La futura integración usará VULNMINER 2.1.0 con el modelo 2.0.1 activo. Los controles y notificaciones de CI pertenecen a esa etapa.

La [validación reproducida](validacion-ampliacion.md) recoge la línea base, la regresión y las limitaciones verificadas.
