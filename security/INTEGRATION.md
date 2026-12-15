# VULNMINER 2.1.1 en el snapshot de confianza de DSS

Este conjunto local contiene el candidato 2.1.1, el modelo activo 2.0.1 dentro del wheel y los insumos de su contrato JSON 1.0. El wheel tiene 141 969 bytes y SHA-256 `1ed0628e0f0c813805137f181c54a1f08d93a22a4c73976ccebd1d4aacfe8f35`. La política original conserva su SHA-256 `fcf96a659b422709f083ca45c72fdd6234bc01794755591a1dc3d5f00de6b538`.

`requirements-ci.lock` fija las dependencias del analizador y `report-validation.lock` las del adaptador de DSS. En Ubuntu 24.04 x86-64, usar CPython 3.12.12, instalar el wheel con `--no-index --no-deps`, y obtener los wheels de terceros con `--only-binary=:all:` y `--require-hashes` sobre ambos locks. Ejecutar `pip check` después de la instalación.

Los ejemplos Windows y el log de 87 pruebas corresponden a 2.1.1. Verificar `verification.json` para conocer el estado de los ejemplos Ubuntu. Solo sirven para habilitar el snapshot los tres ejemplos Ubuntu producidos por una instalación de 2.1.1 en el entorno objetivo, con reporte y código de proceso coincidentes. Los códigos `1` y `2` bloquean. Los `0` solo certifican el resultado del control aplicable, junto con los demás controles requeridos por el Gate.

La detección crítica de extremo a extremo no está acreditada. Los 78 hallazgos sin categoría de la comparación siguen pendientes. La política original produjo `1` sobre el árbol DSS comparado. El `0` de `warn` se obtuvo únicamente al simular otra política. No se ha autorizado un cambio a la política efectiva.

Preservar los bytes de los insumos y evidencias. Los archivos bajo `security/` pertenecen exclusivamente al snapshot de confianza. Las instrucciones completas de preparación y la evidencia local forman parte del paquete de transferencia de VULNMINER 2.1.1 para DSS.
