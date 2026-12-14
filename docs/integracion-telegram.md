# Notificaciones de bloqueos de DSS por Telegram

El workflow [DSS Telegram](../.github/workflows/telegram-notifications.yml) se activa al completarse **DSS DevSecOps**. Envía un aviso cuando el Gate rechaza un PR y existe un análisis verificable de VULNMINER con código `1`. Esto cubre las tres etapas de integración y prepara E02 y E12 de la tabla 3 del enunciado académico.

## Flujo y credenciales

1. **Validar evidencia para Telegram** obtiene el código del SHA inmutable de la rama por defecto asociado al evento `workflow_run`. Usa el token integrado de GitHub con permisos de solo lectura para consultar el workflow, el intento, el PR abierto, sus ramas y commits, los jobs y los artefactos. Comprueba los padres del merge y que el YAML productor sea idéntico en la rama por defecto, snapshot, base, head y merge. El SHA configurado en `DSS_CI_TRUSTED_SHA` debe coincidir con la punta protegida `ci-trusted` y con el snapshot identificado por el productor.
2. El job descarga los artefactos `dss-gate-<intento>` y `dss-security-<intento>` de la ejecución verificada. Comprueba la identidad y el SHA-256 publicados por GitHub, coteja el artefacto de seguridad con la constancia del Gate y comprueba el SHA-256 de cada reporte bloqueante registrado por el escáner. Lee los ZIP en memoria, con un máximo de 8 MiB comprimidos, 20 MiB declarados tras expansión y 16 entradas. Admite nombres concretos y valida la estructura, procedencia, política, modelos y conteos del JSON. La descarga firmada del almacén recibe únicamente su URL de corta vigencia. [Evento `workflow_run`](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_run) · [API de artefactos](https://docs.github.com/en/rest/actions/artifacts).
3. **Enviar aviso por Telegram** obtiene el remitente del mismo SHA de la rama por defecto. Recibe el resumen validado y accede a `TELEGRAM_BOT_TOKEN` y `TELEGRAM_CHAT_ID` del entorno protegido `dss-telegram` solo en el paso de envío. El workflow prescinde de código del PR, dependencias externas de Python, cachés y permisos de escritura. El resultado de Telegram pertenece a su ejecución independiente. Solo **DevSecOps Gate** debe configurarse como comprobación requerida para este flujo. [Preparación de GitHub y del snapshot](preparacion-github-actions.md).

El aviso usa texto plano y contiene el autor del PR, aunque el actor que disparó la ejecución sea otra persona. Incluye el SHA de cada árbol bloqueante, el total de señales potenciales y el desglose de los bloqueantes. En DEV, si head y merge tienen bloqueantes, una coincidencia de ID, huella y clasificación se cuenta una vez. Los desgloses OWASP pueden incluir varias etiquetas para el mismo hallazgo. Los nombres de servicios se normalizan a nombres conocidos. Las ramas o identificadores que no pasan la validación se omiten o cancelan el envío. El bot recibe los campos del resumen, sin rutas, evidencia, código, logs ni reportes. El mensaje queda acotado a 4096 unidades UTF-16, con un enlace al intento para consultar detalles según los permisos de GitHub. [`sendMessage`](https://core.telegram.org/bots/api#sendmessage).

## Crear el bot y configurar GitHub

1. Abrir el chat oficial **@BotFather** y ejecutar `/newbot`. Elegir un nombre y un usuario de bot, y guardar el token en un gestor de secretos. [Tutorial de Telegram](https://core.telegram.org/bots/tutorial#obtain-your-bot-token).
2. Crear o seleccionar un grupo privado con participantes autorizados para recibir el resumen. Añadir el bot con permiso para enviar mensajes. Desde el grupo, dirigirle un comando como `/start@NombreDelBot`.
3. Obtener el identificador numérico de `message.chat.id` en la respuesta de `getUpdates`, incluidos los signos negativos en grupos. Para evitar guardar el token en el historial del navegador o de la terminal, ejecutar el siguiente bloque en el intérprete interactivo de Python en un equipo de confianza. Muestra únicamente los IDs de chats de grupo. Si aparecen varios, repetir el paso con un bot dedicado y un único grupo de prueba. `getUpdates` requiere que el bot carezca de webhook activo. [`getUpdates`](https://core.telegram.org/bots/api#getupdates).

   ```python
   import getpass, http.client, json
   token = getpass.getpass("Token del bot: ")
   with http.client.HTTPSConnection("api.telegram.org", timeout=8) as api:
       api.request("GET", f"/bot{token}/getUpdates?limit=20")
       response = api.getresponse()
       if response.status != 200:
           raise SystemExit(f"Telegram devolvió HTTP {response.status}")
       updates = json.load(response)["result"]
   del token
   for chat_id in sorted({chat["id"] for update in updates
                          if (chat := update.get("message", {}).get("chat", {})).get("type")
                          in ("group", "supergroup")}):
       print(chat_id)
   ```

4. Con autorización administrativa, crear `dss-telegram` en **Settings → Environments**. En **Deployment branches and tags**, elegir **Selected branches and tags** y añadir exclusivamente la rama por defecto protegida, normalmente `main`, con tipo **Branch**. Restringir el bypass administrativo cuando esté disponible. Guardar el token y el ID directamente en **Environment secrets** con los nombres exactos `TELEGRAM_BOT_TOKEN` y `TELEGRAM_CHAT_ID`. Mantener el alcance de ambos secretos en ese entorno para impedir que un workflow de una rama candidata del propio repositorio los solicite. En un repositorio privado o interno, GitHub exige Pro, Team o Enterprise para estos secretos y reglas. Confirmar primero que el plan del repositorio autorizado admite esa configuración. [Entornos de GitHub](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments) · [Reglas de ramas de despliegue](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments).
5. Una vez autorizados el repositorio de evaluación y la distribución de VULNMINER, instalar el notificador en la rama por defecto protegida. Mantener las rutas de control alineadas en las ramas de producto y en el snapshot. Aplicar CODEOWNERS y las reglas de revisión y de no bypass a workflow, scripts y referencia de confianza. La rama `ci-trusted` debe apuntar al SHA configurado. Los valores concretos de propietarios los proporciona el administrador. [Preparación remota y restricciones de distribución](preparacion-github-actions.md).

## Prueba controlada y procedimientos académicos

Ejecuta las pruebas locales desde la raíz del repositorio en PowerShell.

```powershell
$env:PYTHONPATH = '.github/devsecops'
python -B -m unittest discover -s .github/devsecops/tests -p 'test_telegram*.py' -v
```

Las pruebas simulan HTTP y los artefactos de Actions. Las pruebas que construyen el mensaje con hallazgos reales buscan `.dss-reports/vulnminer-210-dss/review/full/analisis-ci.json`. Si falta ese archivo local, se omiten con un motivo explícito. El ejemplo de abajo conserva los hallazgos, el SHA y los identificadores del informe local. El modo DEV y el ID `123` se ajustaron en memoria para probar el contrato del mensaje. Su enlace es ilustrativo.

```text
DSS · Integración bloqueada
Repositorio: DSS/local-verification
Responsable en GitHub: local-verification
PR #9 · feature/local-review → dev
Commits analizados: merge 829c6f780a07512392bb930c8216abbaf1fb681f
Hallazgos potenciales del análisis: 673 · Bloqueantes: 91
Componentes afectados (bloqueantes): AUDIT 11, AUTH 31, Raíz DSS 15, STEGO 34
OWASP (bloqueantes): A05:2025 2, Sin categoría 89
Severidad (bloqueantes): Alta 2, Informativa 89
Las vulnerabilidades confirmadas requieren revisión humana. Este reporte contiene señales del modelo.
Ejecución de GitHub Actions: https://github.com/DSS/local-verification/actions/runs/123/attempts/1
```

### E02 · Bloqueo con aviso entregado

1. Usar el repositorio autorizado, con el Gate requerido, el entorno `dss-telegram` restringido a la rama por defecto y el bot configurado en el grupo de evaluación. Abrir un PR del mismo repositorio desde `feature/*` hacia `dev`. Usar una revisión autorizada que produzca un código `1` verificable con la política activa.
2. Comprobar en **DSS DevSecOps** que se validaron las ramas, el análisis informó código `1` con JSON válido y **DevSecOps Gate** falló para el merge vigente. Confirmar en el PR que GitHub impide la integración.
3. En **DSS Telegram**, verificar `ready` en preparación y `sent` en entrega. Corroborar el aviso en el grupo y cotejar PR, SHA, conteos y enlace. Guardar evidencia de ambos runs y de la entrega con los permisos del curso. Si se exige demostrar una vulnerabilidad confirmada, el equipo debe respaldar un hallazgo mediante revisión independiente. El código `1` por sí solo acredita el efecto de la política sobre los hallazgos potenciales.

### E12 · Fallo de envío con el merge bloqueado

1. En el repositorio y grupo de prueba autorizados, quitar al bot el acceso de envío al chat para provocar un error real de la API. Generar otra ejecución de **DSS DevSecOps** sobre un PR vigente con el mismo tipo de bloqueo verificable de E02. Si se reutiliza el run de E02, elegir **Re-run all jobs** para producir todas las evidencias en el nuevo intento.
2. Confirmar `ready` y luego `http_error` con su código HTTP en el workflow **DSS Telegram**. Verificar que **DevSecOps Gate** sigue fallido y el PR no se puede integrar. Revisar que el artefacto de entrega contiene únicamente los datos operativos.
3. Restaurar el acceso del bot al chat. Si se necesita confirmar la recuperación, iniciar otro intento del workflow productor con un PR vigente.

## Fallos, vigencia y rotación

- Los artefactos `dss-telegram-preparation-*` y `dss-telegram-delivery-*` se retienen 14 días y registran resultados separados. `invalid_source` indica evidencias insuficientes o incoherentes. `no_security_block` indica que la ejecución carece de un bloqueo de seguridad que deba notificarse, por ejemplo cuando solo fallaron pruebas. Los fallos puros del escáner o del control de ramas se registran en el pipeline principal.
- La entrega registra estados como `missing_credentials`, `invalid_credentials`, `http_error`, `timeout` e `invalid_response`. Usa HTTPS con timeout de 8 segundos. Solo reintenta respuestas HTTP 429 explícitas con `retry_after` entre 1 y 5 segundos y un máximo de tres intentos. Una respuesta ambigua se registra sin repetir el envío, ya que Telegram pudo haber aceptado el mensaje. Se omite la repetición manual del workflow notificador. Un nuevo intento del workflow productor puede generar un nuevo aviso. La entrega carece de garantía de unicidad entre distintos intentos del productor.
- Si GitHub no asocia inequívocamente el PR, por ejemplo en algunos forks, si el PR cambió o se cerró, o si el productor ya no coincide con el snapshot y el workflow aprobados, el notificador rechaza la evidencia. Los cambios y rotaciones de controles requieren una nueva ejecución vigente. La ruta de descarga y los permisos efectivos se deben comprobar en la primera ejecución remota autorizada.
- Si se compromete el token, revocarlo mediante `/revoke` en **@BotFather**, obtener uno nuevo y sustituir el secreto en todos los destinos autorizados. Revisar miembros y permisos del grupo, rotar `TELEGRAM_CHAT_ID` si se cambia el chat y generar un intento nuevo de prueba. La configuración remota y la entrega real siguen pendientes.
