# Validación aislada de VULNMINER 2.1.1 en Ubuntu

El job `validate-vulnminer-candidate` corre solo en el PR `feature/vulnminer-2.1.1-product` → `dev`. Usa Ubuntu 24.04, CPython 3.12.12, el wheel de esta rama, dependencias con hashes y fixtures estáticos. No usa credenciales, no altera ramas y no participa en `DevSecOps Gate`.

Los tres ejemplos del snapshot proceden de la validación local en Ubuntu 24.04 con CPython 3.12.12. `verification.json` contiene el registro original `ubuntu.json`, incluidas las huellas comprobadas de los tres reportes incorporados byte a byte. El run de GitHub Actions 49474797211 confirmó el mismo contrato por separado. Los ejemplos y sus manifiestos viven en `ci-trusted`.
