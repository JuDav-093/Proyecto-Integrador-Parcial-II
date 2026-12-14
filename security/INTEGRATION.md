# VULNMINER 2.1.0 en Proyecto_P1_DSS

Este paquete conserva el wheel original de **139 220 bytes**, con SHA-256 `91f599d083911a4b11f2fe96296a61e5ed05cbcbfc3d1f989c42e9bf260562d9`. Contiene los dos clasificadores supervisados **2.0.1**, sus umbrales, el pipeline SEMMA, los mapeos CWE/OWASP y el catálogo. El cargador usa exclusivamente los recursos de la instalación y verifica las huellas de los clasificadores antes de abrir los archivos Joblib. El [manifiesto del modelo](model-manifest.json) identifica el origen de todos los recursos y sus huellas.

## Integridad e instalación en Ubuntu

Use Git en una ruta absoluta de `PATH`, un checkout de historial completo y CPython **3.12.12** en Ubuntu **24.04 x86-64**, tal como fija el workflow consumidor. Python **3.13.13 x86-64** es la versión comprobada en Windows y la registrada en el entrenamiento. Aunque el wheel declara Python `>=3.11`, este lock fija versiones de NumPy y SciPy que requieren `>=3.12`. Instale desde un directorio confiable y use PyPI o un espejo que sirva los mismos bytes.

```bash
cd /ruta/confiable/devsecops-integration
bundle="$(pwd -P)"
sha256sum --check --strict SHA256SUMS

python3.12 --version  # CPython 3.12.12
work="$(mktemp -d)"
python3.12 -m venv "$work/venv"
py="$work/venv/bin/python"
"$py" -I -m pip --isolated install --no-index --no-deps "$bundle/vulnminer-2.1.0-py3-none-any.whl"
"$py" -I -m pip --isolated install --index-url https://pypi.org/simple \
  --only-binary=:all: --require-hashes -r "$bundle/requirements-ci.lock"
"$py" -I -m pip --isolated check
"$work/venv/bin/vulnminer" version
```

El lock fija las dependencias directas y transitivas de ejecución. La gramática de Python proviene de `ast` en la biblioteca estándar. Los analizadores de JavaScript, TypeScript y TSX usan las gramáticas instaladas por los paquetes de Tree-sitter. Con el lock se instalaron 23 dependencias en Ubuntu y 24 en Windows, donde se añade Colorama. Pandas figura en el entorno de entrenamiento y queda fuera del entorno de inferencia.

## Invocación y alcance

```bash
vulnminer ci . --base-sha BASE_SHA --head-sha HEAD_SHA --policy RUTA_CONFIABLE --output ./reportes
```

Desde un directorio confiable, invoque el ejecutable por su ruta absoluta con la raíz del repositorio candidato como argumento. Mantenga la política y el directorio de reportes fuera del checkout evaluado.

```bash
env -u PYTHONPATH PYTHONSAFEPATH=1 "$work/venv/bin/vulnminer" ci "$CANDIDATE" \
  --base-sha "$BASE_SHA" --head-sha "$HEAD_SHA" \
  --policy "$bundle/security-policy.yml" --output "$work/reportes"
```

| Parámetro | Uso |
| --- | --- |
| `PATH` | Raíz del repositorio Git. El valor predeterminado es `.`. |
| `--base-sha`, `--head-sha` | Hashes completos de commits disponibles localmente. El árbol analizado es el de `HEAD_SHA`. |
| `--policy` | YAML obligatorio. La ruta relativa se interpreta desde el directorio de invocación. |
| `--output`, `-o` | Directorio para `analisis-ci.json`. El valor predeterminado es `./reports`. |
| `--mode` | `incremental` por defecto. `full` recorre los componentes de todo el árbol dentro del alcance soportado. |
| `--repo`, `--pr-number`, `--source-branch`, `--target-branch`, `--actor`, `--run-id` | Metadatos opcionales. El número de PR debe ser positivo. |

El diff y la comparación histórica usan un único `merge-base(BASE_SHA, HEAD_SHA)`. El reporte distingue `metadata.base_sha`, `metadata.head_sha` y `metadata.merge_base_sha`. Configure `fetch-depth: 0` y confirme que ambos commits estén disponibles. Para analizar un commit de integración, pase su SHA como `--head-sha`. Para un escaneo completo de un único árbol, use `--mode full` y ese SHA en ambos parámetros.

El modo incremental analiza archivos completos y amplía el alcance al microservicio afectado. Configuraciones, dependencias, eliminaciones y cambios transversales pueden activar el alcance completo. El detector usa heurísticas y carece de un grafo de dependencias. Los enlaces, submódulos, formatos ajenos al analizador y los límites de lectura afectan la cobertura. La política de ejemplo bloquea severidad alta o crítica y hallazgos sin categoría. Un fallo de análisis requerido de HEAD produce código `2`, independientemente de las advertencias que la política permita en la comparación histórica.

## Reporte y decisión

| Código del proceso | `result.status` | `result.security_decision` | Significado |
| --- | --- | --- | --- |
| `0` | `passed` | `policy_satisfied` | El análisis se completó y la política se satisface. Pueden existir vulnerabilidades fuera de lo detectado. |
| `1` | `blocked` | `policy_violated` | El análisis se completó y hay hallazgos bloqueantes. |
| `2` | `error` | `assessment_failed` | Falló una operación requerida. El error prevalece sobre los hallazgos. Puede faltar el JSON si falla la escritura o la invocación. |

El [esquema JSON 1.0](schemas/analisis-ci.schema.json) se derivó de los productores de la versión 2.1.0, incluidos `ci/runner.py`, `reporting/json_reporter.py`, `ci/comparison.py` y `analyzers/base.py`. Modela las secciones reales y los campos que pueden ser nulos o faltar en errores tempranos.

| Sección | Contenido |
| --- | --- |
| `metadata` | Versiones, huellas del modelo y del dataset, commits, modalidad, política y huella, tiempos y metadatos del PR. |
| `scope`, `files` | Componentes, motivo del alcance, cambios, análisis directo y contextual, exclusiones, formatos no soportados y eliminaciones. |
| `summary`, `findings` | Conteos y hallazgos de HEAD con OWASP/CWE, severidad, confianza, evidencia sin fragmentos, procedencia y decisión de bloqueo. |
| `comparison` | Estado y cobertura histórica. Conserva predicciones resueltas o de correspondencia incierta por separado. |
| `result` | Estado, código, decisión, errores, advertencias y categorías sin evaluación cuando están disponibles. |

Verifique en el workflow que el código del proceso coincida con el JSON y que las versiones, los SHA, la modalidad y la política sean los esperados. El conteo de hallazgos con `blocking: true` debe coincidir con `summary.findings_blocking`. Los falsos positivos, los falsos negativos y las categorías sin evaluación limitan el control. Un cambio clasificado como resuelto indica que la predicción dejó de aparecer entre los dos árboles.

## Evidencia y procedencia

Los archivos `examples/exit-{0,1,2}.json` son copias byte a byte de las pruebas originales en Windows. `examples/ubuntu/` conserva los JSON de la repetición en Ubuntu. Los escenarios evaluaron un cambio de documentación, la incorporación del proyecto de prueba y la confirmación de un YAML inválido en el commit siguiente. El [registro de verificación](verification.json) identifica plataformas, versiones, estados, huellas y conteos.

Se conservaron los bytes de las salidas, incluidos sus finales de línea. El exportador de VULNMINER aplica la redacción de patrones de credenciales y deja `code_snippet` vacío en CI. Los metadatos proceden de un repositorio temporal de pruebas. La preparación del paquete comprobó el JSON y la ausencia del valor ficticio usado en la prueba.

## Traslado al checkout de confianza

1. Verifique `SHA256SUMS` en este paquete y conserve esa copia como referencia del proveedor.
2. En el directorio `security/` de la referencia de confianza de Proyecto_P1_DSS, copie el wheel y `security-policy.yml` con sus nombres originales. Copie `requirements-ci.lock` como **`vulnminer-requirements.lock`**, que es el nombre que espera el workflow. Mantenga los archivos del modelo dentro del wheel. El esquema, el manifiesto, los avisos de licencia y los ejemplos sirven de referencia para revisar el contrato.
3. El workflow también requiere **`vulnminer_contract.py`**. El adaptador de Proyecto_P1_DSS debe implementar `verify_runtime(bundle, candidate, expected, env)` y `validate_report(report, expected, exit_code)`. Para la primera función, compruebe la ruta de los recursos del paquete instalado y sus huellas, la carga de `InferenceEngine` y los parsers. Para la segunda, use el esquema y contraste los valores con la ejecución y el contexto Git. Este paquete proporciona los insumos para esa etapa.
4. Una vez añadido y revisado el adaptador, genere el manifiesto del consumidor desde su directorio `security/` y compruebe las huellas desde el checkout de confianza. Si incorpora otros archivos al manifiesto, inclúyalos como rutas relativas. Preserve los bytes al trasladarlos, incluidos los finales de línea de los ejemplos.

```bash
cd "$TRUSTED_SECURITY"
sha256sum vulnminer-2.1.0-py3-none-any.whl security-policy.yml \
  vulnminer-requirements.lock vulnminer_contract.py > SHA256SUMS
sha256sum --check --strict SHA256SUMS
```

El workflow obtiene ese checkout de confianza mediante `DSS_CI_TRUSTED_SHA`. La licencia de redistribución del software y los pesos requiere confirmación de sus titulares antes de incorporarlos a otra distribución. [Avisos y procedencia de licencias](LICENSES.md).
