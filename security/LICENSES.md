# Licencias y atribuciones

## VULNMINER y modelos

El wheel identifica al **Laboratorio Software Seguro ESPE** como autor del proyecto. En la revisión local `1bb4ba809223fa8827eaecc7003843bb0d2652d5` y en el wheel original no se encontró una declaración de licencia para el software o para los clasificadores activos. La política original también carece de una declaración propia. Antes de redistribuir estos artefactos, confirme el permiso o la licencia con sus titulares. Que el repositorio sea visible en GitHub no establece una licencia de redistribución. [Guía de GitHub sobre licencias](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/licensing-a-repository).

## Estándares incorporados

- El catálogo y los reportes hacen referencia a **OWASP Top 10:2025**, © 2021–2025 OWASP Top 10 Team. Su documentación indica **CC BY 3.0 Unported**. El catálogo de VULNMINER incorpora descripciones en español y correspondencias con CWE. [Documento original](https://top10.owasp.org/2025/) · [Licencia](https://creativecommons.org/licenses/by/3.0/).
- El catálogo y los reportes hacen referencia a **OWASP API Security Top 10:2023**, © 2023 OWASP API Security Project team. La documentación indica **CC BY-SA 4.0**. El catálogo incluye descripciones en español y mapeos de VULNMINER. [Aviso del proyecto](https://api-security.owasp.org/editions/2023/en/0x00-header/) · [Licencia](https://creativecommons.org/licenses/by-sa/4.0/).
- Los mapeos referencian **Common Weakness Enumeration (CWE™)**, © 2006–2026 The MITRE Corporation. Los términos de MITRE condicionan las copias de CWE a reproducir el aviso de copyright y su licencia. Conserve estos avisos y consulte los términos al reutilizar contenido CWE. [Términos de uso de MITRE](https://cwe.mitre.org/about/termsofuse.html).

## Fuentes del entrenamiento

El repositorio documenta MIT para la compilación Zenodo 13870382, CC BY 4.0 para la compilación JsVul 18195839 y MIT para los controles provenientes de FastAPI y NestJS. Las condiciones de los fragmentos de terceros se determinan en sus repositorios de origen. Este paquete conserva la procedencia y las huellas del corpus sin distribuir sus registros ni los extractos de código. Las licencias de las compilaciones se registran como atribución de las fuentes. [Documentación del corpus activo](https://github.com/MartinCordero7/Modelo-Mineria-de-Datos-DSS/blob/1bb4ba809223fa8827eaecc7003843bb0d2652d5/docs/DATASET.md#corpus-activo-201) · [Fuentes incrementales](https://github.com/MartinCordero7/Modelo-Mineria-de-Datos-DSS/blob/6bec24f14ebecd1084be845e71273e16e0c19b31/data/metadata/dataset_additions_v2_0_1.json).

## Dependencias de ejecución

El paquete entrega el lock y las huellas de PyPI. Las dependencias se instalan por separado y sus distribuciones conservan sus avisos. Esta tabla resume la licencia declarada en los metadatos de las versiones verificadas. NumPy y SciPy tienen avisos adicionales de componentes compilados que pueden variar según la plataforma.

| Licencia principal o declaración | Distribuciones del lock |
| --- | --- |
| MIT | annotated-doc, annotated-types, markdown-it-py, mdurl, narwhals, pydantic, pydantic-core, PyYAML, Rich, Tree-sitter, tree-sitter-javascript, tree-sitter-typescript, Typer, typing-inspection |
| BSD-3-Clause | cloudpickle, Joblib, scikit-learn, SciPy, threadpoolctl, Colorama (Windows) |
| BSD-2-Clause | Pygments |
| ISC | Shellingham |
| PSF-2.0 | typing-extensions |
| BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0 | NumPy |
