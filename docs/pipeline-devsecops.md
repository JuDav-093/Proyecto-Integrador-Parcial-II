# Pipeline DevSecOps DSS

[`.github/workflows/devsecops.yml`](../.github/workflows/devsecops.yml) ejecuta los controles de integración en runners alojados por GitHub con Ubuntu 24.04. Se activa en Pull Requests hacia `dev`, `test` y `main` con `opened`, `synchronize`, `reopened` y `edited`. El último evento vuelve a evaluar los cambios de destino. Cada PR tiene su propio grupo de concurrencia por origen de workflow. Una corrida nueva cancela la anterior del mismo grupo. Los jobs tienen límites de 8, 40, 45 y 8 minutos. Los archivos modificados nunca se usan como filtro de activación.

```mermaid
flowchart TD
    A[Pull Request hacia dev, test o main] --> B[Validación de ramas DSS]
    B -->|Ruta permitida y evidencia cargada| S[VULNMINER DSS]
    B -->|Ruta permitida y evidencia cargada| T[Compilación y pruebas DSS]
    B --> G[DevSecOps Gate]
    S --> G
    T --> G
    G -->|Controles y evidencias válidos, merge vigente| P[Aprobado]
    G -->|Cualquier requisito incumplido| R[Rechazado]
```

| Destino | Origen permitido | Minería de datos | Controles DSS |
| --- | --- | --- | --- |
| `dev` | `feature/*`, incluso de un fork | Incremental sobre head y merge | Compilación, dependencias, unitarias e integraciones |
| `test` | `dev` del repositorio oficial | Completo sobre merge | DEV más pruebas funcionales, API, autenticación y autorización |
| `main` | `test` del repositorio oficial | Completo sobre merge | TEST más regresión de seguridad, Nginx y topología final |

`branches` ejecuta las pruebas de los controles CI desde el snapshot confiable. Luego lee el archivo del evento de GitHub y compara IDs numéricos de repositorio para las promociones. `security` y `tests` dependen de `branches` y corren en paralelo. `gate` depende de los tres y usa `always()`. Acepta exclusivamente `success` con verificación explícita y una carga confirmada mediante el ID y el digest del artefacto. Un job fallido, cancelado, omitido o sin evidencia bloquea. Una cancelación del run completo puede impedir que GitHub termine la evaluación. La única comprobación final se llama exactamente **`DevSecOps Gate`**.

## Commits y vigencia

El evento aporta `pull_request.base.sha` y `pull_request.head.sha`. `github.sha` identifica el merge de prueba. Ambos jobs obtienen el merge con historial completo y verifican sus dos padres, en orden base y head, y que Git determine un ancestro común único. La falta de historial, los padres incoherentes o un diff que Git no puede calcular bloquean el control.

DEV hace dos invocaciones. En `head/` analiza el checkout del head con `--base-sha` de la base y `--head-sha` del head. El alcance incremental se contrasta con el ancestro común. En `merge/` aplica el modo incremental al checkout integrado, con `--base-sha` de la base y `--head-sha` del merge, para cubrir el código resultante de la integración. TEST y MAIN ejecutan el modo completo sobre el merge. Las pruebas siempre usan ese merge. Los reportes identifican cada SHA evaluado y se comprueba su identidad antes de aprobar.

El Gate consulta el PR abierto al final y compara sus ramas, repositorios, SHAs y `merge_commit_sha` con los del evento. La protección remota deberá exigir ramas actualizadas y un check vigente para cubrir cambios posteriores a esa consulta. El método de merge previsto es **merge commit**, para conservar el árbol validado. [Semántica del merge de prueba y comprobaciones requeridas](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks).

## Fuente de confianza de VULNMINER

El administrador debe preparar un commit revisado en una referencia dedicada y protegida del repositorio oficial y configurar su SHA completo en la variable de Actions `DSS_CI_TRUSTED_SHA`. El checkout `trusted/` se hace por ese SHA. El código propuesto está en `candidate/`, en un checkout separado. `security/` vive en la referencia de confianza y queda fuera de las ramas de producto.

| Archivo en `security/` | Procedencia |
| --- | --- |
| `vulnminer-2.1.0-py3-none-any.whl` | Distribución original 2.1.0, con origen y huella publicada verificables |
| `security-policy.yml` | Política original de esa versión y revisión aprobada para DSS |
| `requirements-ci.lock` | Lock original del proveedor. El consumidor usa este nombre directamente y conserva sus bytes. |
| `model-manifest.json`, `schemas/analisis-ci.schema.json` | Manifiesto del modelo activo y JSON Schema 2020-12 del reporte 1.0 |
| `examples/`, `verification.json`, `INTEGRATION.md`, `LICENSES.md` | Seis reportes auténticos, registro del proveedor, contrato y avisos de licencia |
| `SHA256SUMS` | Manifiesto original del proveedor, preservado byte a byte |
| `SHA256SUMS.dss`, `report-validation.lock`, `vulnminer_contract.py`, `tests/` | Huellas, dependencias del validador, adaptador y pruebas de contrato de DSS |

El wheel mide **139 220 bytes** y su SHA-256 es `91f599d083911a4b11f2fe96296a61e5ed05cbcbfc3d1f989c42e9bf260562d9`. El lock original tiene SHA-256 `642c32004d4639c5f223787322315ecb43da6871d177bea0b3cdf79abbea82ff`. La política original tiene SHA-256 `fcf96a659b422709f083ca45c72fdd6234bc01794755591a1dc3d5f00de6b538`.

Los 13 archivos del manifiesto original y los seis recursos de inferencia del wheel coincidieron con sus huellas. El modelo **2.0.1** conserva ambos clasificadores y sus umbrales. Las huellas de `binary_classifier.joblib` y `multilabel_classifier.joblib` son, respectivamente, `957e2c1d289ef641fe351d944fa21dcb556dc88a3d84a0de239ba7bbf3d604ff` y `9aa9d9390d9bca16b40813ec2c9f26abe486bcc17cd9dfa496ab7b13fe729850`.

En el snapshot revisado, comprueba los dos manifiestos. `.gitattributes` preserva los bytes de los insumos al pasar entre Windows y Linux. Si se revisa el adaptador o su lock, se actualiza `SHA256SUMS.dss` en la fuente protegida. Los wheels 2.0.0 y 2.0.1 presentes localmente están fuera del paquete consumido por CI.

```bash
cd security
sha256sum --check --strict SHA256SUMS
sha256sum --check --strict SHA256SUMS.dss
```

El job verifica los dos manifiestos, crea un entorno virtual limpio e instala el wheel con `--no-index --no-deps`. Instala las dependencias binarias con `--require-hashes`, ejecuta `pip check` y prueba el consumidor con los seis reportes. El lock adicional de DSS fija JSON Schema y el comprobador de fechas. Se verificaron CPython 3.13.13 en Windows y 3.12.12 en un contenedor Linux Debian. El proveedor comprobó también Ubuntu 24.04.5 x86-64 con 3.12.12. Se usaron scikit-learn 1.9.1, Joblib 1.6.0, NumPy 2.5.5, SciPy 1.18.1, Tree-sitter 0.27.0 y las gramáticas JS 0.25.0 y TS/TSX 0.23.2, fijados por el lock original.

`verify_runtime` comprueba los recursos del paquete instalado en el entorno virtual antes de cargar `InferenceEngine` y ejecuta pruebas de parseo para Python AST, JavaScript, TypeScript y TSX. El escáner se invoca por ruta absoluta desde el directorio de confianza, con la ruta del candidato como argumento y sin `PYTHONPATH` heredado. El cargador de VULNMINER usa sus recursos instalados y verifica los dos Joblib antes de abrirlos.

`validate_report` exige JSON estricto, el esquema 1.0 y formatos de fecha válidos. Contrasta `metadata.base_sha`, `head_sha`, `merge_base_sha`, las etiquetas de ejecución, versiones, huellas del modelo y dataset y la política cargada. Verifica los cambios Git y que los archivos analizados estén en el árbol esperado. Recuenta `summary` a partir de `scope`, `files`, `findings`, `comparison` y `result`, y contrasta cada marca de bloqueo con la política original. Un reporte de error temprano puede tener metadatos nulos según el esquema. Conserva su valor diagnóstico y jamás autoriza el Gate.

Los seis ejemplos pasan las pruebas de contrato. Los conteos de los tres reportes Windows coinciden con `verification.json`, pero los SHA de sus ejecuciones difieren de los de ese registro. Para esos tres ejemplos, las pruebas fijan los SHA de los reportes autenticados por `SHA256SUMS`. Los SHA de Ubuntu coinciden con el registro. Estas pruebas verifican la interpretación del formato y de los estados del proceso.

La invocación de referencia, desde un checkout limpio de la versión evaluada y con el entorno verificado, es la siguiente. En CI se incluyen además `--repo`, `--pr-number`, `--source-branch`, `--target-branch`, `--actor` y `--run-id` a partir del evento y la ejecución.

```bash
vulnminer ci . --base-sha "$BASE_SHA" --head-sha "$ANALYZED_SHA" \
  --policy "$TRUSTED_SECURITY/security-policy.yml" --mode full --output ./reportes
```

| Código | `result.status` | `result.security_decision` | Decisión del control de seguridad |
| --- | --- | --- | --- |
| `0` | `passed` | `policy_satisfied` | Acepta si `analisis-ci.json` está presente, es válido y tiene cero bloqueantes. |
| `1` | `blocked` | `policy_violated` | Rechaza y conserva la evidencia disponible. |
| `2` | `error` | `assessment_failed` | Rechaza, incluso cuando el error precede a la creación del JSON. |
| Cualquier otro | Fuera del contrato | Fuera del contrato | Rechaza. |

Los reportes archivables se conservan byte a byte. Un reporte ausente o inválido, una huella incorrecta o una diferencia de SHA bloquean el control aunque el proceso devuelva `0`.

## Ejecutor y evidencias

CI usa Python 3.13.13, Node.js 24.15.0 y Docker Compose 5.8.1, cuyo binario Linux x86-64 se verifica por SHA-256. Docker Engine y Git provienen de la imagen `ubuntu-24.04`. El preflight comprueba el daemon, el plugin Compose con `up --wait`, Node, Python, la configuración y los lockfiles. El ejecutor valida Compose, construye e instala dentro de los contenedores y corre `python scripts/run_checks.py --stage <dev|test|main>` con entorno aislado, credenciales, claves, bases y proyecto Compose efímeros. Su limpieza se comprueba como control obligatorio. El ejecutor limpia ante fallos ordinarios y el runner alojado se descarta cuando termina o se cancela el job.

El código `0` de `run_checks.py` requiere además un `summary.json` del perfil esperado, todos sus controles y logs, y los JUnit XML o JSON de Jest válidos con el mínimo de casos y sin fallos, errores u omisiones. El job recuenta con los lectores del ejecutor y comprueba los casos individuales de Jest. Los códigos `1` (fallos), `2` (infraestructura) y cualquier otro impiden aprobar. Los controles y mínimos se corresponden con el [inventario de automatización local](automatizacion-pruebas.md).

Los artefactos oficiales retienen evidencias durante **14 días** y sus pasos de carga se intentan incluso al fallar un control. Una carga fallida deja el job en fallo.

| Artefacto | Contenido |
| --- | --- |
| `dss-branches-*` | `branch-validation.json` y metadatos del PR |
| `dss-security-*` | `security-execution.json`, logs filtrados y `head/` o `merge/` con `analisis-ci.json` y metadatos del análisis disponibles |
| `dss-tests-*` | `test-execution.json`, `summary.json`, JUnit XML, JSON de Jest y logs por control disponibles |
| `dss-gate-*` | `gate.json` con decisión, motivos, resultados e identificadores de evidencia |

Se archivan nombres permitidos desde directorios de evidencia aislados. Los logs y reportes de pruebas se filtran para retirar claves privadas, JWT, credenciales reconocidas y los valores hexadecimales temporales del ejecutor. Un reporte del analizador con material sensible reconocido se retiene fuera del artefacto y bloquea la aprobación. Los directorios de claves, `.env`, bases, cuarentena e imágenes de usuarios quedan fuera de los patrones de carga. El resumen de GitHub muestra ramas, head, merge, SHAs informados por el analizador, versión, bloqueantes, pruebas, decisión y motivos de rechazo.

## Análisis real del proyecto

Se evaluó DSS el 8 de diciembre de 2026 sobre un repositorio temporal de 226 archivos que incorpora el trabajo local. El árbol de base corresponde byte a byte al árbol `6e9b43b02cf25aa987dcd5bb3c12f0a0d9c6eedb` del HEAD original. El head temporal `9c55d9fbc5a147d61a3de6d5d47ee1fa80980fed` y el merge temporal `a52055f1fc245cdaa9344894e3088f4e03bbd17a` comparten el árbol `b60aca1aa69ea0230edba4d5b49b3db4f8e69d28`. El adaptador verificó los SHA, el ancestro, el diff y las rutas reportadas. La documentación se actualizó después de la toma de ese snapshot.

| Ejecución | Código | Analizados | Excluidos | Formato no soportado | Hallazgos | Bloqueantes | Errores |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Windows, incremental y full sobre el snapshot inicial | 1 cada una | 156 | 0 | 22 | 677 | 90 | 0 |
| Contenedor Linux, incremental del head final | 1 | 156 | 0 | 22 | 677 | 91 | 0 |
| Contenedor Linux, incremental del merge final | 1 | 156 | 0 | 22 | 677 | 91 | 0 |
| Contenedor Linux, full del merge final | 1 | 156 | 0 | 22 | 677 | 91 | 0 |

El cambio entre los resultados de Windows y Linux corresponde a snapshots distintos. El diff final contiene 75 cambios y el escáner clasificó 53 archivos como análisis directo y 103 por contexto. El incremental amplió el alcance por cambios transversales. VULNMINER inventarió `auth-ms` en `ms-users-nestjs/` (54 archivos), `stego-ms` (67), `audit-migrate` para `audit-ms/` (13) y la raíz de Compose y scripts (22). `gateway/nginx.conf` se registró como formato no soportado. El resultado no mide la seguridad de la configuración de Nginx ni reemplaza su validación del perfil MAIN.

En el resultado final hubo 675 hallazgos informativos y 2 altos. Los conteos de etiquetas OWASP permiten que un hallazgo figure en más de una categoría.

| OWASP | Hallazgos etiquetados |
| --- | ---: |
| `A01:2025` | 392 |
| `A05:2025` | 343 |
| `A02:2025` | 38 |
| `A06:2025` | 14 |
| `A07:2025` | 6 |
| `A04:2025` | 4 |
| `A08:2025` | 2 |
| `API1:2023` | 2 |
| Sin categoría | 89 |

Los 91 bloqueantes se explican por dos severidades altas y 89 hallazgos informativos sin categoría. Los dos casos altos son falsos positivos de `A05:2025`/CWE-89. En STEGO, el generador de muestras manipula buffers y `findById` emplea un valor parametrizado. Los restantes se registraron como 88 limitaciones de clasificación y un caso pendiente de revisión operativa del servidor de demostración. Consulta el inventario por ubicación y la revisión en el archivo local `docs/revision-vulnminer.md`.

El Gate local quedó **rechazado** con los reportes reales de código `1`. En el ensayo aislado se omitió el job de aplicación y se conservaron los reportes sin simular artefactos de GitHub. También se rechazó la sustitución del ancla por el SHA del merge. Una prueba negativa real en Windows con un SHA base inválido devolvió `2` y entregó un JSON de error válido. La evidencia local está en `.dss-reports/vulnminer-210-dss/`, con el ensayo Linux final en `final/`. El código `0` se verificó como contrato con los reportes auténticos del proveedor.

## Protección remota pendiente

Consulta la [guía de puesta en servicio y los escenarios oficiales E01–E12](preparacion-github-actions.md) y la [comparación de políticas en modo sombra](evaluacion-politica-vulnminer.md). El plan especifica quién puede controlar la variable de confianza, la disponibilidad por plan y cómo renovar la evidencia del merge.

El workflow [DSS Telegram](integracion-telegram.md) valida la procedencia y los digests de los reportes bloqueantes y registra la entrega por separado. `DevSecOps Gate` sigue siendo el único control final obligatorio.

La [revisión de excepciones](excepciones-seguridad.md) se ejecuta en modo sombra y conserva la decisión de VULNMINER como entrada del Gate. Las dos propuestas de STEGO requieren aprobación y expiración expresas. La revalidación posterior al aislamiento de la demo mantiene el código `1` y 91 bloqueantes. La propuesta hipotética para ambos falsos positivos deja 89 bloqueantes. Resultados y revisión individual en el archivo local `docs/revision-vulnminer.md`.

El YAML fija las acciones por SHA completo. Los permisos del token son de lectura, los checkouts descartan las credenciales al terminar y el Gate recibe acceso de lectura a PR para la consulta final. Los procesos que inspeccionan o ejecutan código del PR tienen un entorno reducido. El job de pruebas coteja con Git los archivos que definen o ejecutan los controles, incluyendo el ejecutor, suites, scripts, configuración Docker, manifiestos y lockfiles. Las diferencias en rutas protegidas requieren que sus propietarios revisen el cambio y actualicen el snapshot de confianza mediante un proceso administrado. El workflow rechaza enlaces simbólicos y submódulos en los árboles que inspecciona para mantener los archivos del sujeto dentro del checkout.

Una ejecución `pull_request` puede tomar el YAML del merge del PR. El nombre del check y el proveedor GitHub Actions identifican el estado reportado. Para autenticar el archivo que lo emitió, se requiere una ejecución desde una fuente independiente protegida y verificar que la regla se aplique.

1. Usar el destino privado autorizado `JuDav-093/Proyecto-Integrador-Parcial-II` y sus runners de GitHub Actions para el proyecto académico. Los avisos del proveedor registran que el software y los clasificadores no tienen licencia de redistribución declarada. Preparar un commit revisado con `security/`, los controles y la configuración de confianza. Proteger la referencia y limitar la escritura sobre ella y sobre `DSS_CI_TRUSTED_SHA` a administradores autorizados. El SHA configurado debe identificar ese commit independiente. El workflow rechaza el head y el merge de prueba como anclas antes del checkout. El bootstrap debe incorporar el ejecutor de la etapa anterior y el control CI en las tres ramas. [Avisos del proveedor](https://github.com/JuDav-093/Proyecto-Integrador-Parcial-II/blob/ci-trusted/security/LICENSES.md) · [Licencias en GitHub](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/licensing-a-repository).
2. Sustituir `OWNER` en [la plantilla CODEOWNERS](../.github/CODEOWNERS.example) por las cuentas o equipos elegidos por el administrador, con permiso de escritura. Activar `.github/CODEOWNERS` en las ramas protegidas y en la fuente de confianza. Exigir revisiones de propietarios, invalidar aprobaciones antiguas ante nuevos pushes y restringir bypass, pushes directos, borrado y force pushes.
3. En una organización con la función disponible, exigir el workflow de la referencia protegida mediante un Ruleset de organización o empresa y delimitarlo a `dev`, `test` y `main`. El administrador debe aportar el repositorio y ref de confianza, los propietarios y el plan de GitHub. Para un repositorio sin Required Workflows, la alternativa es un check emitido por una GitHub App de CI administrada fuera del PR y exigido con ese origen. GitHub ejecuta los tipos predeterminados para workflows de Ruleset, por lo que hay que verificar especialmente el cambio de destino y que requiera una nueva ejecución de confianza antes del merge. [Reglas de workflows requeridos](https://docs.github.com/en/enterprise-cloud@latest/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets#require-workflows-to-pass-before-merging).
4. Tras observar corridas válidas, exigir **`DevSecOps Gate`** con su fuente autorizada y la opción estricta de rama actualizada. Permitir solo merge commits y probar avances de base, cambio de destino, promociones desde forks, modificación de controles y evidencia ausente. La merge queue requiere un flujo adicional para `merge_group`; este diseño usa el merge de prueba de un PR individual.

## Verificación y límites actuales

- `actionlint` 1.7.12 pasó sobre el workflow en Windows. Se verificaron los SHA completos de [checkout](https://github.com/actions/checkout/commit/de0fac2e4500dabe0009e67214ff5f5447ce83dd), [setup-python](https://github.com/actions/setup-python/commit/a309ff8b426b58ec0e2a45f0f869d46889d02405), [setup-node](https://github.com/actions/setup-node/commit/48b55a011bda9f5d6aeb4c2d9c7362e8dae4041e) y [upload-artifact](https://github.com/actions/upload-artifact/commit/bbbca2ddaa5d8feaa63e36b76fdaad77386f024f). [Binario de Compose](https://github.com/docker/compose/releases/expanded_assets/v5.8.1).
- Las **16** pruebas DevSecOps y las **6** de contrato pasaron en Windows 11 y en un contenedor Linux Debian con Python 3.12.12. Pasaron además **31** regresiones focalizadas de STEGO para la consulta parametrizada y la generación de muestras.
- Los reportes previos de `run_checks.py` conservan DEV (**218**), TEST (**244**) y MAIN (**257**), con código `0`, sin fallos ni omisiones. Se obtuvieron desde Windows con contenedores Linux. Esta intervención no reconstruyó el stack completo.
- Quedan pendientes el ensayo de extremo a extremo en un runner Ubuntu de GitHub, las cargas de artefactos de Actions y la configuración remota. La autorización para distribuir el snapshot es un requisito previo al ensayo remoto. El resultado `1` impide aprobar el proyecto con la política actual.
- Los modelos pueden producir falsos positivos y falsos negativos. El reporte identifica categorías sin clasificación publicada o sin positivos en la prueba reservada, entre ellas `A03:2025`, `A08:2025`, `API4:2023` y `API8:2023`. El alcance depende de los formatos que el analizador admite y de su heurística de componentes. Las pruebas de contrato verifican las salidas del proceso y del JSON, sin medir de nuevo la calidad predictiva.

### Cobertura de Nginx

VULNMINER sigue registrando `gateway/nginx.conf` como formato no soportado. El control `nginx -t` de MAIN comprueba sintaxis y archivos referidos. TEST y MAIN ejercitan rutas permitidas, denegación de rutas internas y cuarentena, JWT y correlación, límite de subida, límite de login y manejo de caídas del upstream. MAIN comprueba además recuperación y exposición exclusiva en loopback. [Alcance de `nginx -t`](https://nginx.org/en/docs/switches.html).

Se añadió a la prueba HTTP existente la comprobación de `nosniff`, `DENY`, `no-referrer`, `no-store` y ausencia de versión en la cabecera `Server`, tanto para una respuesta exitosa como para un rechazo del gateway. MAIN volvió a pasar **257 pruebas**, junto con `nginx -t`, topología y limpieza Docker. La revisión de `proxy_set_header` confirmó la eliminación de `X-Service-Credential` y `X-Forwarded-For` en la configuración. La terminación TLS externa corresponde al entorno de despliegue.
