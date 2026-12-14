# Evaluación de la política de bloqueo de DSS

El análisis completo existente del commit temporal `829c6f780a07512392bb930c8216abbaf1fb681f` evaluó **157 archivos** y produjo **673 hallazgos**, de los cuales **91 bloquean**. VULNMINER 2.1.0, con el modelo 2.0.1, devolvió `1`. El JSON pasa el contrato 1.0, la comparación histórica figura como `complete` y el reporte registra cero errores de análisis. Hubo 22 archivos de formato no soportado en HEAD, incluido `gateway/nginx.conf`, que genera una advertencia y cuya configuración se verifica por separado en MAIN.

Se contrastó la huella de `analisis-ci.json` (`f686baddf491dc123832e73b841e838cf54723cda08b2c9d18d356e2233330b5`) con la evidencia del ensayo de excepciones. El adaptador revalidó el reporte con `security/security-policy.yml`, cuya huella es `fcf96a659b422709f083ca45c72fdd6234bc01794755591a1dc3d5f00de6b538`. Los motivos de los 91 bloqueantes se reprodujeron con `Policy.reasons()` del wheel instalado. La comparación usa el análisis y la revisión existentes en el archivo local `docs/revision-vulnminer.md`. No se realizó otra revisión manual del conjunto de 673 ni otra ejecución del modelo.

## Causas exactas

| Motivo exclusivo | Cantidad | Condición activa |
| --- | ---: | --- |
| `uncategorized_finding` | 89 | `uncategorized: block` con `category_scores` vacío. |
| `blocking_severity:high` | 2 | `Alta` coincide con `blocking_severities: [critical, high]`. |
| Varios motivos en un mismo hallazgo | 0 | Los conjuntos son disjuntos en este reporte. |

`pending_review: by_severity` no añade el motivo independiente `pending_review`. La lista `preexisting_blocking_severities` está vacía. Los 57 bloqueantes preexistentes quedaron bloqueados por las reglas generales. Los demás fueron 25 nuevos, 3 modificados y 6 de relación histórica desconocida. Las reglas `analysis_errors: error` e `incomplete_analysis: error` producen un rechazo preventivo de ejecución cuando se cumplen sus condiciones. En esta corrida no aportaron bloqueos. `unsupported_files: warn` produjo 22 advertencias de HEAD y 7 históricas.

| Dimensión | Solo falta de categoría | Solo severidad alta |
| --- | ---: | ---: |
| Severidad | 89 informativos | 2 altos |
| OWASP web | 89 sin categoría | 2 `A05:2025` |
| OWASP API | 89 sin categoría | 2 sin categoría API |
| CWE | 89 `CWE-NoDefinida` | 2 `CWE-89` |
| Estado de verificación del modelo | 89 `Pendiente de revisión` | 2 `Requiere verificación` |
| Evidencia reportada | 65 referencias estáticas y 24 de configuración, sin sustento específico | 2 pistas sintácticas CWE-89 |
| Fragmento de código en el reporte | 0 | 0 |

Dos de las 89 referencias genéricas añaden contexto HTTP, una estática y otra de configuración. Una referencia o pista orienta la revisión, pero la verificación técnica exige contrastar la operación con el código y su contexto. Los dos CWE-89 ya revisados son falsos positivos comprobados. La falta de clasificación justifica una revisión, sin establecer por sí sola que exista una vulnerabilidad o que el código sea seguro.

| Componente identificado por VULNMINER | Solo falta de categoría | Solo severidad alta | Total |
| --- | ---: | ---: | ---: |
| STEGO (`stego-ms`) | 32 | 2 | 34 |
| AUTH (`auth-ms`) | 31 | 0 | 31 |
| Raíz DSS (`Proyecto_P1_DSS`) | 15 | 0 | 15 |
| AUDIT (`audit-migrate`) | 11 | 0 | 11 |
| **Total** | **89** | **2** | **91** |

El recuento y los resultados sombra quedaron en `.dss-reports/vulnminer-210-dss/review/policy-evaluation.json`. Las dos distribuciones centrales se pueden reproducir desde la raíz en PowerShell.

```powershell
$source = '.dss-reports/vulnminer-210-dss/review/full/analisis-ci.json'
Get-FileHash -LiteralPath $source -Algorithm SHA256
$report = Get-Content -LiteralPath $source -Encoding utf8 -Raw | ConvertFrom-Json
$blocks = $report.findings | Where-Object { $_.blocking }
$blocks | Group-Object { $_.blocking_reasons -join ' + ' } | Select-Object Count, Name
$report.findings | Group-Object verification_status | Select-Object Count, Name
```

## Comparación en modo sombra

| Alternativa | Resultado sobre la evidencia actual | Riesgo operativo |
| --- | --- | --- |
| **A · Política original** | **91 bloqueantes. Rechazo.** Es la única política activa. | Es reproducible y conservadora. Mezcla señales genéricas con casos de severidad alta en una misma cola y puede demorar la promoción de cambios legítimos. |
| **B · A con dos excepciones simuladas** | **89 bloqueantes. Rechazo.** Solo se proyecta retirar `5066d7b5c26156717ff3bf03` y `7f032b7289fd65b276e61de0`. | Resuelve dos falsos positivos concretos administrativamente. Exige vigilar el alcance, la evidencia, la fecha y el aprobador. Las dos propuestas reales siguen pendientes. |
| **C · Severidad, evidencia y revisión obligatoria** | **Revisión requerida y merge cerrado.** Hay 671 hallazgos en el estado reportado `Pendiente de revisión` y 2 falsos positivos con disposición formal pendiente. Se comprobaron 0 vulnerabilidades bloqueantes en el conjunto de 91 ya revisado. | Separa diagnóstico técnico y decisión, pero puede ampliar la cola y crear divergencias entre revisores. Exige criterios de cierre escritos, capacidad de revisión y trazabilidad por ID. |

En C, los 671 pendientes se desglosan en 89 del grupo actualmente bloqueado y 582 hoy no bloqueantes. Se contabilizaron por el estado existente en el JSON. Es una simulación conservadora que los deriva a revisión, no un dictamen sobre su explotabilidad. Con los dos trámites de falso positivo aún abiertos hay 673 elementos que impiden cerrar el ensayo de revisión, sin convertir ese número en un conteo de vulnerabilidades.

En la propuesta C, una vulnerabilidad bloqueante respaldada por evidencia técnica verificada se registra como **bloqueada**. Una alerta no concluyente se registra como **revisión requerida** y mantiene cerrado el merge hasta que un revisor autorizado documente su disposición por ID y huella. La severidad prioriza el orden de revisión. Una excepción inválida, vencida o sin autorización jamás retira el hallazgo. Errores del modelo, JSON inválido, ejecución incompleta, fallo u omisión de controles obligatorios y códigos de salida inesperados mantienen el rechazo preventivo. Se comprobaron estos cierres y el estado de revisión requerida con condiciones controladas sin editar los reportes reales. Las 257 pruebas de MAIN provienen de una ejecución local previa con contenedores Linux. El ensayo sombra no aporta un estado exitoso a GitHub.

**Recomendación.** Mantener A para la integración académica y usar C como cola de revisión en paralelo. Revisar primero los hallazgos con evidencia o impacto potencial alto y agrupar patrones repetidos conservando su huella y disposición individual. B corrige el registro de dos falsos positivos, pero no habilita ninguna promoción. La Tabla 1 del enunciado oficial (pág. 7) exige que un `1` del analizador bloquee el merge. Cualquier cambio efectivo debe respetar ese contrato o contar con una aclaración expresa del docente, además de la autorización del proyecto. [Plan de GitHub y escenarios oficiales](preparacion-github-actions.md).
