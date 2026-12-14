# Validación de la ampliación

Validación local del 6 de diciembre de 2026 en Windows con Node.js 24.15.0, Python 3.13.13, Docker Engine 29.5.2 y Docker Compose 5.1.4. Las pruebas de PostgreSQL y el sistema integral se ejecutaron en contenedores Linux con PostgreSQL 16.16.

## Estado inicial

- AUTH usa NestJS, TypeORM y PostgreSQL para usuarios y asignaciones de roles. Conserva Argon2id, JWT RS256 con emisor y audiencia, versión de sesión y autorización RBAC consultada en la base de datos. TypeORM sincroniza el esquema inicial y el ejecutor aprovisiona los usuarios sintéticos en la base aislada de cada prueba. Su controlador público de salud responde en `/api/v1/health`. Swagger está previsto para desarrollo.
- STEGO usa Express y su propio PostgreSQL. Conserva la migración SQL de resultados, el validador de imágenes PNG/BMP, la persistencia parametrizada y el almacenamiento temporal y de cuarentena. Su cliente REST presenta el JWT y una credencial S2S a AUTH, y el servicio comprueba la propiedad del resultado. El servicio ya tenía registros de auditoría estructurados y OpenAPI con colección Postman.
- El Compose original construyó ambas imágenes. El arranque se detuvo al publicar `127.0.0.1:5432`, que estaba ocupado por el PostgreSQL local de Windows. El contenedor STEGO de esa comprobación se detuvo al terminar y su volumen se conservó. Faltaba además el PEM privado de producción, que el repositorio esperaba como configuración local.
- La imagen anterior de STEGO dejaba fuera `db/migrations/`. Los JWT de prueba podían firmarse con un par nuevo y verificarse con un PEM distinto. La prueba E2E de AUTH apuntaba al antiguo `GET /` y necesitaba PostgreSQL y rutas a un par de claves.

## Pruebas anteriores y regresión

| Suite | Iniciales aprobadas | Iniciales fallidas | Finales aprobadas | Finales fallidas |
| --- | ---: | ---: | ---: | ---: |
| AUTH unitaria | 1 | 0 | 1 | 0 |
| AUTH E2E | 0 | 1 | 1 | 0 |
| STEGO unitarias | 156 | 0 | 156 | 0 |
| STEGO integración y API funcional | 4 | 19 | 23 | 0 |
| STEGO seguridad | 4 | 9 | 13 | 0 |
| STEGO PostgreSQL | 4 | 5 | 9 | 0 |

Las ejecuciones explícitas de estas suites registraron cero pruebas omitidas. `npm test` de la raíz solo ejecuta las 192 pruebas sin PostgreSQL de STEGO. Las 9 de su repositorio PostgreSQL se invocan mediante `test:db`. AUTH disponía de una prueba unitaria y una E2E, sin suites separadas para seguridad o integración de base de datos.

La primera prueba E2E de AUTH falló por configuración ausente. Se ejecutó con PostgreSQL y se corrigió su aserción al endpoint real de salud, conservando la inicialización de la aplicación completa. Las primeras pruebas PostgreSQL de STEGO fallaron en las consultas que requerían un servidor de pruebas alcanzable. Los test de JWT de STEGO ahora comparten el par efímero en cada suite. La imagen copia el SQL de migración, y Compose lo aplica de forma idempotente antes de arrancar STEGO.

## Pruebas nuevas y validación de infraestructura

| Verificación | Resultado |
| --- | --- |
| AUDIT, validación y API con dependencias simuladas | 36 aprobadas |
| AUDIT, migración y operaciones contra PostgreSQL | 8 aprobadas |
| Integración por Nginx con AUTH, STEGO y AUDIT | 8 aprobadas, incluidos los siete casos y su prueba agrupadora |
| Compilación AUTH, sintaxis JS de STEGO y compilación de módulos Python | Correctas |
| `nginx -t`, validación de Compose y contrato OpenAPI generado | Correctos |

Los filtros `-m` de Pytest seleccionan las dos suites de AUDIT de forma complementaria. En conjunto se ejecutaron sus 44 pruebas. La prueba integral se ejecutó con `DSS_TEST_OUTAGE=1`, sin casos omitidos. Comprobó el login exitoso y fallido, la asignación y revocación de ADMIN con el mismo JWT, la carga válida y el rechazo de imágenes, el acceso administrativo, la separación de identidades S2S y el bloqueo de rutas internas. También comprobó trazabilidad mediante un mismo UUID, límites de carga, fallo seguro y recuperación al detener y reiniciar AUTH o AUDIT.

`docker compose up -d --build --wait --wait-timeout 180` terminó correctamente en el proyecto aislado `dss-audit-verificacion`. Los cuatro servicios de larga duración y las tres bases quedaron saludables. `audit-migrate` terminó con código 0. Se verificó por separado la creación de roles y la migración en un volumen AUDIT vacío. El gateway de prueba quedó en `127.0.0.1:18080` porque el puerto 8080 estaba ocupado. Se conservaron los volúmenes existentes.

## Archivos de la ampliación

| Área | Archivos |
| --- | --- |
| AUDIT | `audit-ms/audit_service/` contiene los esquemas, el API, la autorización y el acceso PostgreSQL. `audit-ms/alembic/`, `audit-ms/alembic.ini` y `audit-ms/db/01-runtime.sh` contienen el aprovisionamiento y la migración. Se añadieron Dockerfile, dependencias fijadas y pruebas en `audit-ms/tests/`. |
| AUTH | `src/auth/auth.controller.ts`, `src/auth/auth.service.ts`, `src/users/users.controller.ts`, `src/user-roles/user-roles.controller.ts` y `src/common/audit.ts` emiten y autorizan eventos. El middleware de correlación y el filtro de excepciones registran identificadores. Se actualizaron el Dockerfile, sus exclusiones de compilación y `test/app.e2e-spec.ts`. |
| STEGO | Se actualizaron el controlador de esteganografía, el cliente AUTH, los middlewares de acceso, autenticación y errores, y `src/utils/audit.js`. Se corrigió la configuración de claves en los fixtures, y se actualizaron el Dockerfile, sus exclusiones, OpenAPI y Postman. |
| Infraestructura y pruebas | `docker-compose.yml`, `docker-compose.dev.yml`, `docker-compose.test.yml`, `gateway/nginx.conf`, `.env.example`, `.gitignore`, `scripts/init-compose-env.js`, `scripts/test-stack.js` y las plantillas de entorno de AUTH y STEGO. |
| Documentación | `README.md`, `docs/ampliacion-devsecops.md`, `docs/arquitectura-ampliada.md`, `docs/audit.openapi.json` y este informe. |

## Límites observados

- La centralización es de mejor esfuerzo. Un productor conserva el ID y registra la pérdida de entrega. El registro local está sujeto a la retención del contenedor. Véase [Indisponibilidad y recuperación](ampliacion-devsecops.md#indisponibilidad-y-recuperación).
- AUTH conserva `synchronize: true` y las cuentas del seed histórico son exclusivas de demostración. Las dependencias existentes de STEGO siguen declarando Multer 1.x. El `npm ci` del contenedor de pruebas informó 21 avisos de vulnerabilidad entre dependencias directas y transitivas, incluidas las de desarrollo.
- Los scripts históricos `run-demo-servers.js` y `start-auth.js` simulan decisiones de autorización. Las verificaciones de RBAC, persistencia y trazabilidad de este informe ejecutaron los microservicios reales mediante Compose.
- Pytest mostró un aviso de deprecación de Starlette por el cliente `TestClient` basado en HTTPX. Las pruebas de API finalizaron correctamente.
- HTTPS y la gestión de secretos para entornos remotos, la automatización de GitHub Actions, la integración de VULNMINER y las notificaciones pertenecen al trabajo posterior.
