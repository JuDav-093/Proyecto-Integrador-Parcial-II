# Automatización local de pruebas DSS

El ejecutor de la raíz valida construcción, dependencias y pruebas de AUTH, STEGO, AUDIT y Nginx. Cada ejecución crea un proyecto Compose nuevo y genera reportes aptos para archivarse en CI.

## Comandos

Requiere Python 3.11 o posterior, Node.js 22 o posterior y Docker con el plugin Compose y soporte de `up --wait`. Docker debe poder montar archivos temporales del host y descargar imágenes y dependencias si faltan en caché. Python en el host usa la biblioteca estándar. Las aplicaciones se instalan en contenedores desde los lockfiles npm y los requisitos Python fijados con hashes.

```bash
python scripts/run_checks.py --stage dev
python scripts/run_checks.py --stage test
python scripts/run_checks.py --stage main
```

Los comandos se ejecutan desde la raíz en Windows y Linux. Usa `python3` si ese es el nombre del ejecutable. TEST y MAIN usan un puerto libre de loopback de forma predeterminada. También puedes indicar un puerto disponible, incluido 18080.

```bash
python scripts/run_checks.py --stage test --gateway-port 18081
python scripts/run_checks.py --stage main --gateway-port 18080 --output-dir .dss-reports
python -m unittest discover -s scripts/tests -v
```

El último comando comprueba el ejecutor. Sus casos se cuentan por separado de las pruebas de la aplicación.

## Controles por etapa

El flujo académico previsto es `feature/* → dev → test → main`. Los perfiles son selecciones locales y se pueden ejecutar desde el checkout actual.

| Control local | DEV | TEST | MAIN |
| --- | --- | --- | --- |
| Construcción Docker, TypeScript de AUTH, sintaxis de STEGO y AUDIT, dependencias | Sí | Sí | Sí |
| Unitarias de AUTH, STEGO y esquemas de AUDIT | Sí | Sí | Sí |
| Smoke de AUTH con PostgreSQL, integración de STEGO, PostgreSQL de STEGO y AUDIT | Sí | Sí | Sí |
| API de AUDIT e integración funcional del sistema con autenticación y autorización | | Sí | Sí |
| Regresión de seguridad de STEGO, sintaxis de Nginx, estado y publicación de puertos | | | Sí |
| Reportes y limpieza | Sí | Sí | Sí |

La integración HTTP de STEGO conserva su conjunto completo desde DEV. TEST y MAIN ejecutan el mismo E2E, incluidas las interrupciones temporales de AUTH y AUDIT. MAIN vuelve a esperar los health checks tras el E2E y comprueba la arquitectura publicada.

El [pipeline DevSecOps](pipeline-devsecops.md) incorpora el control de ramas, exige la evidencia de minería y reutiliza el ejecutor para cada perfil. El resumen del ejecutor es `summary.json`. VULNMINER genera `analisis-ci.json`. Un [workflow independiente de Telegram](integracion-telegram.md) consume evidencia verificable de bloqueos. Su configuración remota está pendiente.

## Inventario de suites

Los comandos de la tabla son los de cada framework. El ejecutor selecciona el contenedor, la configuración y la ruta del reporte. Para los comandos de contenedores por servicio, consulta la [guía de verificación](ampliacion-devsecops.md#comandos-de-verificación).

| Suite e infraestructura | Framework y comando desde el servicio | Casos | Validación |
| --- | --- | ---: | --- |
| AUTH `src/app.controller.spec.ts`. NestJS Testing sin base. | Vitest, `npm test` | 1 | Unidad del controlador de salud. |
| AUTH `test/app.e2e-spec.ts`. NestJS real, PostgreSQL y PEM de prueba. | Vitest y Supertest, `npm run test:e2e` | 1 | Smoke HTTP e integración de inicialización. |
| STEGO `tests/unit/`. Funciones, servicios, disco temporal, Sharp y dobles donde corresponde. | Jest, `npm run test:unit -- --runInBand` | 156 | Unidades e integraciones de componentes. |
| STEGO `tests/integration/steganography.api.test.js`. Express con dobles de AUTH y persistencia. | Jest y Supertest, `npm run test:integration -- --runInBand` | 16 | API funcional, carga, JWT, autorizaciones y consultas. |
| STEGO `tests/integration/analysisFlow.test.js`. Express, motor LSB real, disco temporal, repositorio y AUTH simulados. | Mismo comando de integración | 7 | Análisis, cuarentena, propiedad, fallos de persistencia y logs. |
| STEGO `tests/integration/analysisRepository.db.test.js`. PostgreSQL real con migración SQL. | Jest, `npm run test:db` | 9 | Persistencia, lectura y restricciones. |
| STEGO `tests/security/jwtSecurity.test.js`, `imageSecurity.test.js`, `zeroTrustAuth.test.js`. Express, claves efímeras y AUTH simulado. | Jest y Supertest, `npm run test:security -- --runInBand` | 13 | Seguridad de JWT, validación de imágenes, revocación y fallos de AUTH. |
| AUDIT `tests/test_validation.py`. Pydantic sin servicios externos. | Pytest, `python -m pytest tests/test_validation.py` | 20 | Unidad de esquemas, metadatos, paginación y filtros. |
| AUDIT `tests/test_api.py`. FastAPI con dependencias de PostgreSQL y AUTH sustituidas. | Pytest y TestClient, `python -m pytest tests/test_api.py` | 16 | API, S2S, autorización, firmas, errores e idempotencia HTTP. |
| AUDIT `tests/test_postgres.py`. PostgreSQL real, migración Alembic y rol `audit_app`. | Pytest, `python -m pytest -m postgres` | 8 | Persistencia, filtros, conflictos, integridad y privilegios de solo anexado. |
| Sistema `scripts/test-stack.js`. Tres servicios, tres bases, Nginx, claves y cuentas de prueba. | Node Test Runner, `node --test scripts/test-stack.js` con el entorno del perfil | 10 | E2E funcional, API, autenticación, autorización, trazabilidad y resiliencia. |

Jest y Vitest devuelven 0 si pasa la suite y 1 ante fallos normales. Pytest usa 0 si pasa, 1 para fallos, 2 para interrupción o errores de colección, 3 para fallos internos, 4 para errores de uso y 5 si no seleccionó pruebas. Node Test Runner devuelve 0 si pasa y un valor distinto de 0 ante fallos. El ejecutor conserva los códigos originales. `npm test` en la raíz sigue ejecutando solo la batería general de STEGO.

### Detalle de STEGO en `tests/unit/`

| Archivo | Casos | Alcance |
| --- | ---: | --- |
| `analysisEngine.contract.test.js` | 5 | Contrato de datos de entrada y salida. |
| `analysisRepository.test.js` | 16 | Repositorio con pool simulado. |
| `audit.test.js` | 7 | Logger con campos permitidos y tolerancia a fallos. |
| `authClient.service.test.js` | 8 | Cliente con transporte simulado y validación de decisiones. |
| `classifier.test.js` | 17 | Clasificador. |
| `file.utils.test.js` | 9 | Nombres, firmas y eliminación temporal. |
| `fileStorage.service.test.js` | 5 | Componente de almacenamiento y disco. |
| `hash.utils.test.js` | 3 | Hashes de búfer y archivos. |
| `imageValidation.service.test.js` | 9 | Componente de validación, decodificador y límites. |
| `lsbAnalyzer.test.js` | 18 | Análisis estadístico. |
| `lsbEngine.test.js` | 10 | Motor, decodificación e integración con su servicio. |
| `pixelReader.test.js` | 18 | Lectura de píxeles en distintos formatos. |
| `results.service.test.js` | 5 | Delegación y registro de dependencias. |
| `samples.test.js` | 15 | Unidades del generador e integración del flujo de muestras. |
| `statistics.test.js` | 11 | Funciones numéricas. |

El detalle forma parte de los 156 casos de STEGO. Cada caso se contabiliza una vez. JUnit de Node cuenta los casos hoja. El informe anterior incluyó siete casos E2E y su prueba agrupadora en el total de ocho de Node.

## Brechas y cambios

- Las dos pruebas propias de AUTH cubrían salud. El E2E anterior ya ejercitaba login válido e inválido y revocación de rol. Ahora AUTH también verifica el rechazo de JWT malformado y de un JWT correctamente firmado y vencido.
- El caso existente de cambio de roles comprueba que CLIENTE recibe 403 al intentar asignarse ADMIN. Conserva la asignación autorizada y la revocación con el mismo JWT.
- El caso nuevo de AUTH comprueba credencial S2S ausente o inválida, rechazo de credenciales en el ámbito incorrecto, decisiones válidas por ámbito y revocación de sesión con logout en HTTP y S2S.
- La prueba adicional de Nginx distingue el 429 del límite de login del error JSON de AUTH. La suite anterior ya cubría tamaño de carga, reenvío del JWT, rutas internas, disponibilidad y correlación.
- Las suites existentes ya cubrían los demás controles de STEGO y AUDIT. La primera ejecución Linux reveló que el saneamiento de un nombre con separadores Windows dependía del host. STEGO ahora obtiene el nombre base con ambos estilos de separadores. La aserción existente se conservó.
- Las pruebas del ejecutor comprueban conteos, omisiones, suites vacías, propagación de fallos y diferenciación de errores de infraestructura.

## Aislamiento y limpieza

Cada corrida genera `dss-check-<perfil>-<id>`, usa archivos Compose explícitos y un `--env-file` temporal. El proceso descarta variables heredadas de los servicios y de Compose. Las credenciales y el par RSA se generan en un directorio temporal privado del host. El contenedor AUTH puede leer el PEM de prueba que se monta durante esa corrida. TEST y MAIN crean dos usuarios ficticios con contraseña aleatoria mediante el script de fixtures.

Las bases usan volúmenes de ese proyecto. Compose espera sus checks de salud y la migración de AUDIT. El ejecutor limpia contenedores, redes, volúmenes e imágenes locales del proyecto temporal. Conserva las imágenes base compartidas, la caché Docker y los reportes. El archivo personal `.env` y los volúmenes de desarrollo se conservan.

## Reportes y códigos de salida

Cada corrida escribe en `.dss-reports/<fecha-UTC>-<perfil>-<id>/` o en un subdirectorio equivalente de `--output-dir`. Guarda JUnit XML de Vitest, Pytest y Node, JSON nativo de Jest y un log por control. `summary.json` incluye perfil, fechas, duración, resultado, código de salida, controles, suites, casos aprobados, fallidos y omitidos, nombres de los fallos y errores de infraestructura. Una suite bloqueada por un fallo anterior aparece como `not_run` y en `omitted_suites`.

| Código | Resultado |
| --- | --- |
| `0` | Controles obligatorios y limpieza completados. |
| `1` | Fallo de construcción, dependencias, pruebas o reporte obligatorio. |
| `2` | Fallo de infraestructura, configuración, migración, salud o limpieza. Argparse también usa 2 para argumentos inválidos. |

Una suite requerida falla si su reporte falta, tiene menos casos aprobados de los esperados, registra omisiones o informa errores. `command_exit_code` conserva el código original del comando. Si ocurren varios fallos, el ejecutor conserva el código del primero y registra también un posible fallo de limpieza.

## Resultados de ejecución

Verificación del 6 de diciembre de 2026 desde Windows con Python 3.13.13, Node.js 24.15.0 y Docker Desktop con contenedores Linux. Las pruebas de aplicación se ejecutaron en las imágenes Linux declaradas por el repositorio. La ejecución del orquestador desde un host Ubuntu queda pendiente. WSL solo tenía la distribución interna de Docker Desktop.

| Perfil | Aprobadas | Fallidas | Omitidas | Duración | Código | Directorio de reportes |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| DEV | 218 | 0 | 0 | 80,451 s | 0 | `20261206T214209Z-dev-11893d9c4272` |
| TEST | 244 | 0 | 0 | 116,796 s | 0 | `20261206T214212Z-test-ae77414450cb` |
| MAIN | 257 | 0 | 0 | 101,022 s | 0 | `20261206T214352Z-main-18731ab40b82` |

Cada directorio está dentro de `.dss-reports/`. TEST usó el puerto 18081 y MAIN recibió el 32768 de forma dinámica. MAIN confirmó el estado saludable de los servicios, el cierre satisfactorio del migrador y la publicación exclusiva de Nginx en loopback. El aviso de deprecación de Starlette para `TestClient` con HTTPX sigue apareciendo en los logs de Pytest y las pruebas de API finalizaron correctamente.

Se comprobaron tres vías de fallo:

- La primera corrida DEV identificó el fallo de saneamiento de nombres en Linux, devolvió código 1 y dejó registrado el caso fallido. El resto de las suites se marcó como pendiente y Docker limpió el proyecto temporal. Reporte local `20261206T214025Z-dev-9ff432570a08`.
- Cinco pruebas del ejecutor aprobaron. Una ejecutó una aserción controlada que falla, comprobó el código 1 y verificó que la suite posterior quedaba marcada como `not_run`. Otras comprobaron que un reporte vacío o con casos omitidos invalida el control.
- Una corrida MAIN con Docker apuntando a un puerto local sin daemon devolvió código 2. El resumen identificó `docker-daemon` como error de infraestructura y registró cero pruebas ejecutadas. Reporte local `20261206T214023Z-main-0d9f2dc0b707`.

## Archivos de esta intervención

| Área | Archivos |
| --- | --- |
| Ejecutor y lectores de reporte | `scripts/run_checks.py`, `scripts/check_reports.py`, `scripts/tests/test_check_reports.py` |
| Configuración y fixtures efímeros | `scripts/init-compose-env.js`, `scripts/seed-checks.mjs`, `.gitignore` |
| Pruebas funcionales, seguridad y portabilidad | `scripts/test-stack.js`, `stego-ms/Dockerfile` en su etapa de pruebas, `stego-ms/src/utils/file.utils.js` |
| Documentación | `README.md`, `docs/ampliacion-devsecops.md`, `docs/automatizacion-pruebas.md` |
