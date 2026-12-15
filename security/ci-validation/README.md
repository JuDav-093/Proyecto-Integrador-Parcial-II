# Validación aislada de VULNMINER 2.1.1 en Ubuntu

El job `validate-vulnminer-candidate` corre solo en el PR `feature/vulnminer-2.1.1-product` → `dev`. Usa Ubuntu 24.04, CPython 3.12.12, el wheel de esta rama, dependencias con hashes y fixtures estáticos. No usa credenciales, no altera ramas y no participa en `DevSecOps Gate`.

El artefacto `vulnminer-2.1.1-ubuntu-*` contiene `exit-0.json`, `exit-1.json`, `exit-2.json` y `ubuntu.json`. Tras revisar sus SHA-256, se incorporan a `examples/ubuntu/`, `verification.json` y `model-manifest.json`; después se regeneran ambos inventarios de hashes y se sincronizan los mismos archivos en el snapshot y en la rama de producto.