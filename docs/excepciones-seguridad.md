# Excepciones de seguridad de DSS

El [registro](../security/security-exceptions.yml) contiene dos propuestas individuales para los falsos positivos de CWE-89 en STEGO. Ambas tienen `status: pending` y `approval: null`. El [evaluador](../security/exception_review.py) genera una decisión en modo sombra. El workflow y DevSecOps Gate siguen usando el resultado original del analizador.

## Evidencia y aprobación

Cada entrada identifica el hallazgo por ID, huella del analizador, componente, archivo, etiquetas OWASP y CWE. `evidence_paths` enumera el archivo del hallazgo y los archivos de contexto necesarios para justificar la excepción. `evidence_sha256` es el SHA-256 de un objeto JSON canónico que asocia cada ruta con el SHA-256 de su blob en el commit evaluado. Cambiar cualquiera de esos blobs, el alcance o la identidad reportada invalida la propuesta. Los controles se aplican a un hallazgo individual. Los patrones y comodines quedan fuera del formato.

El registro distingue `false_positive` y `accepted_risk`. Un responsable autorizado debe revisar la evidencia concreta antes de marcar `approved`. En ese momento se documentan su identidad (`by`), una referencia verificable de decisión (`reference`), la fecha ISO `approved_on` y la fecha ISO `expires_on`. La expiración se aplica desde las 00:00 UTC de la fecha indicada. Aceptar un riesgo comprobado requiere autorización expresa para ese riesgo y su plazo. La revisión de un falso positivo por sí sola no acepta un riesgo.

El administrador debe incorporar el registro y su nueva huella de `SHA256SUMS.dss` a un snapshot revisado desde una referencia con revisiones de propietarios obligatorias. `DSS_CI_TRUSTED_SHA` se configura fuera del PR y apunta a ese commit. El evaluador obtiene el blob directamente del commit anclado y rechaza usar el head o el merge evaluado como fuente. Las personas con acceso a actualizar la referencia y la variable constituyen la autoridad del registro. El evaluador comprueba sus campos, pero la identidad y la autorización del aprobador se verifican en el proceso de revisión protegido.

## Uso y decisión del Gate

Ejecuta el evaluador desde el entorno de VULNMINER ya instalado. Usa el checkout candidato, el checkout de confianza y la evidencia generada en el job del escáner. `context.json` contiene el contexto Git y del proceso utilizado para validar la ejecución. El archivo de salida debe ser nuevo.

```bash
python -I -B security/exception_review.py \
  --candidate "$CANDIDATE" --trusted "$TRUSTED" --pr-head "$PR_HEAD_SHA" \
  --context "$RUN/context.json" --execution "$RUN/full/scan-execution.json" \
  --report "$RUN/full/analisis-ci.json" --output "$RUN/security-exception-review.json"
```

El complemento registra el SHA-256 del reporte, su resultado original, los bloqueantes originales, las excepciones autorizadas, los rechazos por entrada y los bloqueantes restantes. `effective_decision` describe el resultado del evaluador aislado. `hypothetical_if_pending_approved` muestra los candidatos pendientes con evidencia coincidente y el resultado que se obtendría si fueran autorizados. Ni el JSON original ni su código de salida se reescriben. Un error del analizador, un código inesperado, evidencia inválida o ausencia de un registro confiable bloquean la decisión del evaluador.

Una integración futura, previa autorización expresa, debe ejecutar el evaluador en el job de seguridad desde el mismo snapshot protegido y conservar ambos reportes. Para considerar un `1`, se requerirían un JSON válido, una política intacta, ejecución completa, registro confiable y **cero bloqueantes restantes**. Además, el Gate seguiría exigiendo éxito de las ramas, las pruebas y la carga de evidencias. Los códigos `2` y los inesperados nunca podrían autorizar un merge. Activar ese cambio requiere una decisión adicional a la aprobación individual de las excepciones.

En el ensayo real local se leyó el registro pendiente de un commit temporal de confianza independiente. Alterar su copia de trabajo no sustituyó el blob comprometido. Ambas propuestas coincidieron por ID y huella, quedaron pendientes y el resultado sombra conservó los 91 bloqueantes. La hipótesis de aprobar las dos reduce el total a 89 y sigue bloqueando.
