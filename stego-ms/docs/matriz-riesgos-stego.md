# Matriz Sistemática de Activos, Amenazas, Vulnerabilidades, Riesgos y Controles — Microservicio STEGO

> **Universidad de las Fuerzas Armadas ESPE**  
> **Departamento de Ciencias de la Computación**  
> **Asignatura:** Desarrollo de Software Seguro  
> **Componente:** Microservicio STEGO (Recepción segura, Validación, Detección Esteganográfica y Autorización Zero Trust)  
> **Marco Metodológico:** ISO/IEC 27005:2022, NIST SP 800-30 Rev. 1, ISO/IEC 27001:2022 (Anexo A), ISO/IEC 27034, NIST SP 800-207 (Zero Trust).

---

## 1. Metodología Sistemática de Evaluación del Riesgo

La evaluación se estructura bajo una metodología cuantitativa-cualitativa matricial ($3 \times 3$) que calcula explícitamente el **Riesgo Inherente (Inicial)** y el **Riesgo Residual** tras la aplicación de controles de seguridad técnicos y organizativos.

### 1.1 Escala de Probabilidad ($P$)
- **Baja (1):** Muy improbable; requiere alta motivación, acceso privilegiado o condiciones excepcionales no triviales.
- **Media (2):** Posible; vector de ataque conocido, herramientas públicas disponibles, requiere esfuerzo moderado.
- **Alta (3):** Muy probable o recurrente; el vector está directamente expuesto a entradas no confiables de red o clientes anónimos.

### 1.2 Escala de Impacto ($I$)
- **Bajo (1):** Pérdida mínima o degradación imperceptible; sin afectación a la integridad del servicio ni fuga de datos sensibles.
- **Medio (2):** Interrupción parcial, afectación a un usuario específico, pérdida temporal de trazabilidad o necesidad de reprocesamiento.
- **Alto (3):** Compromiso de confidencialidad de identidades, ejecución remota de código (RCE), evasión de controles de acceso, denegación total de servicio (DoS) o compromiso del contenedor.

### 1.3 Matriz de Riesgo ($R = P \times I$)
$$\text{Nivel de Riesgo} = P \times I$$

| Probabilidad \ Impacto | Bajo (1) | Medio (2) | Alto (3) |
| :---: | :---: | :---: | :---: |
| **Alta (3)** | 3 - Medio | 6 - **Alto** | 9 - **Alto** |
| **Media (2)** | 2 - Bajo | 4 - Medio | 6 - **Alto** |
| **Baja (1)** | 1 - Bajo | 2 - Bajo | 3 - Medio |

- **Bajo (1 – 2):** Riesgo aceptable bajo salvaguardas estándar.
- **Medio (3 – 4):** Riesgo tolerable que requiere controles específicos implementados y monitorizados.
- **Alto (6 – 9):** Riesgo crítico inaceptable; requiere controles arquitectónicos y técnicos obligatorios antes de producción.

### 1.4 Estrategias de Tratamiento del Riesgo
- **Mitigar (M):** Reducir la probabilidad o el impacto mediante controles técnicos (Preventivos, Detectivos, Correctivos).
- **Aceptar (A):** Asumir formalmente el riesgo residual cuando el costo de mitigación excede el beneficio o cuando existen límites teóricos conocidos (documentados con total transparencia).
- **Evitar (E):** Eliminar la actividad o vector que genera el riesgo (ej. no decodificar formatos no seguros).
- **Transferir (T):** Delegar la gestión a un tercero especializado o arquitectura perimetral (ej. WAF, reverse proxy).

---

## 2. Inventario de Activos de Información

| ID | Activo | Descripción y Criticidad | Clasificación |
|---|---|---|---|
| **A1** | Archivos de imagen entrantes | Carga útil enviada por clientes; canal no confiable susceptible de contener malware, polyglots o datos ocultos. | Entrada no confiable |
| **A2** | Registros de análisis (`stego_db`) | Trazabilidad histórica en PostgreSQL (`analysis_results`): UUID, hash SHA-256, veredicto, acción e indicadores. | Confidencial / Integridad |
| **A3** | Contexto de identidad y tokens JWT | Identidad declarada (`sub`) y credencial criptográfica de autenticación emitida por AUTH. | Confidencial |
| **A4** | Clave pública de verificación (AUTH) | Material criptográfico asimétrico (`auth_public_key.pem`) para validar firmas RS256. | Integridad crítica |
| **A5** | Credencial de servicio S2S (`X-Service-Credential`) | Secreto compartido para autenticar a STEGO como cliente de confianza ante la API interna de AUTH. | Secreto restringido |
| **A6** | Credenciales de base de datos (`stego_db`) | Usuario y contraseña de acceso al pool PostgreSQL de STEGO. | Secreto restringido |
| **A7** | Bitácoras de auditoría de seguridad | Eventos estructurados JSON generados por `audit.js` para rendición de cuentas y auditoría forense. | Integridad |
| **A8** | Directorio de cuarentena (`storage/quarantine`) | Almacenamiento seguro en disco de imágenes catalogadas como sospechosas o maliciosas. | Restringido |
| **A9** | Recursos del sistema (CPU, Memoria, Disco) | Disponibilidad del microservicio para procesar análisis sin degradación de servicio. | Disponibilidad |
| **A10** | Claves criptográficas y secretos en VCS | Par de claves RSA (`keys/`) y variables de configuración sensible del proyecto. | Secreto institucional crítico |

---

## 3. Matriz Sistemática de Riesgos y Controles

| ID | Activo | Amenaza | Vulnerabilidad | $P_i$ | $I_i$ | Riesgo Inicial | Controles Implementados (Tipo y Evidencia) | $P_r$ | $I_r$ | Riesgo Residual | Tratamiento | Plan de Acción / Justificación |
|---|---|---|---|:---:|:---:|:---:|---|:---:|:---:|:---:|:---:|---|
| **R1** | A1 | Archivo malicioso camuflado (MIME falso, polyglot, scripts) | Confiar en extensión o cabecera `Content-Type` del cliente | 3 | 3 | **9 (Alto)** | **Preventivo:** Validación de extensión (`.png`, `.bmp`), verificación estricta de Magic Bytes binarios con `file-type`, validación cruzada MIME-extensión y decodificación forzada en memoria sin ejecución de código. *(Evidencia: `imageValidation.service.js`, suites `imageSecurity.test`, `imageValidation.service.test`)* | 1 | 2 | **2 (Bajo)** | Mitigar | Control efectivo verificado; solo se leen bytes de píxeles, nunca se interpreta código. |
| **R2** | A9 | Denegación de servicio por descompresión abusiva (Decompression Bomb / Zip Bomb) | Reservar buffers de memoria según dimensiones falsas en cabecera de imagen | 2 | 3 | **6 (Alto)** | **Preventivo:** Límite global de 5 MB (`MAX_FILE_SIZE_BYTES`); límites estrictos de $4096 \times 4096$ px; el lector BMP valida que el tamaño del archivo cubra físicamente los píxeles antes de reservar RAM. *(Evidencia: `pixelReader.js`, suite `pixelReader.test`)* | 1 | 2 | **2 (Bajo)** | Mitigar | Tiempo máximo de cómputo en imagen límite < 0.5s; memoria máxima controlada. |
| **R3** | A1, A8 | *Path Traversal* y sobreescritura de archivos en almacenamiento local | Usar nombres provistos por el usuario en rutas de disco | 2 | 3 | **6 (Alto)** | **Preventivo:** Nombres internos generados exclusivamente como UUID v4 aleatorios; sanitización de nombres (`sanitizeFilename`); validación de contención de ruta en `storage/` con permisos `0700`. *(Evidencia: `fileStorage.service.js`, suite `fileStorage.service.test`)* | 1 | 1 | **1 (Bajo)** | Mitigar | Imposibilidad física de escapar de las carpetas internas mediante `../`. |
| **R4** | A8 | Fuga o ejecución accidental de archivos en cuarentena | Exposición del directorio de cuarentena a endpoints web | 1 | 3 | **3 (Medio)** | **Preventivo / Detectivo:** El directorio de cuarentena no está expuesto mediante ningún middleware estático (`express.static`); permisos de lectura restringidos; aislamiento de archivos marcados como `cuarentena`. *(Evidencia: `steganography.controller.js`, suite `analysisFlow.test`)* | 1 | 1 | **1 (Bajo)** | Mitigar | Los archivos aislados solo pueden ser inspeccionados por personal forense en el servidor. |
| **R5** | A3 | Falsificación de JWT (algoritmo `none`, clave simétrica HMAC espuria, token alterado) | Validación permisiva o insegura de tokens de sesión | 2 | 3 | **6 (Alto)** | **Preventivo:** Verificación asimétrica forzada exclusivamente con algoritmo `RS256` y clave pública de AUTH; validación obligatoria de `exp`, `iss` y `aud`; rechazo de cualquier token alterado. *(Evidencia: `auth.middleware.js`, suite `jwtSecurity.test`)* | 1 | 1 | **1 (Bajo)** | Mitigar | Criptografía asimétrica robusta (RSA 2048-bit); STEGO jamás almacena la clave privada. |
| **R6** | A3 | Escalada de privilegios por tokens vigentes con roles revocados en AUTH | Confiar ciegamente en los claims de roles embebidos en el JWT | 3 | 3 | **9 (Alto)** | **Preventivo / Detectivo (Zero Trust):** En cada petición entrante a `/analyze`, STEGO despacha una consulta en tiempo real a AUTH (`POST /internal/authorization/check`), sin caché; si el rol fue revocado, se rechaza de inmediato con HTTP 403. *(Evidencia: `authClient.service.js`, suite `zeroTrustAuth.test`)* | 1 | 2 | **2 (Bajo)** | Mitigar | Revocación en tiempo real estrictamente implementada según NIST SP 800-207. |
| **R7** | A3 | Evasión de autorización cuando AUTH sufre caída o indisponibilidad | Caer en modo permisivo (Fail-Open) ante fallos de red | 2 | 3 | **6 (Alto)** | **Preventivo (Fail-Secure):** Denegación por defecto: si AUTH no responde, responde con error o agota el timeout (5000 ms), STEGO deniega inmediatamente la petición con HTTP 503 sin procesar la imagen. *(Evidencia: `authClient.service.js`, suite `zeroTrustAuth.test`)* | 1 | 2 | **2 (Bajo)** | Mitigar | Cero confianza: indisponibilidad de la autoridad de seguridad implica bloqueo del pipeline. |
| **R8** | A2 | Acceso no autorizado a análisis históricos de terceros (IDOR) | Consultar resultados pasando solo un ID numérico predecible | 3 | 3 | **9 (Alto)** | **Preventivo / Detectivo:** Identificadores UUID v4 no predecibles; control estricto de propiedad (Ownership Check): STEGO compara el `user_id` del registro con el `sub` del JWT verificado; si difiere, retorna HTTP 403 sin revelar metadatos. *(Evidencia: `steganography.controller.js`, suite `analysisFlow.test: T11`)* | 1 | 1 | **1 (Bajo)** | Mitigar | Separación total de recursos por sujeto autenticado. |
| **R9** | A2 | Inyección SQL (SQLi) en el repositorio de análisis | Concatenar entradas de usuario en sentencias SQL | 2 | 3 | **6 (Alto)** | **Preventivo:** 100% de consultas parametrizadas (`$1, $2, ...`) mediante el driver `pg`; validación de UUID antes de ejecutar consultas; tipos fuertemente tipados y restricciones `CHECK` en tabla PostgreSQL. *(Evidencia: `analysisRepository.js`, suite `analysisRepository.test`, `analysisRepository.db.test`)* | 1 | 1 | **1 (Bajo)** | Mitigar | Parámetros desinfectados a nivel del protocolo binario de PostgreSQL. |
| **R10** | A7 | Fuga de secretos, tokens o datos sensibles en bitácoras | Volcar objetos de petición (`req.headers`, `req.body`, JWT) en logs | 2 | 3 | **6 (Alto)** | **Preventivo:** Logger de auditoría con lista blanca estricta (`ALLOWED_FIELDS`); supresión explícita de encabezados de autorización, tokens y contraseñas; neutralización de inyección de saltos de línea (Log Injection). *(Evidencia: `audit.js`, `accessLog.middleware.js`, suite `audit.test`)* | 1 | 1 | **1 (Bajo)** | Mitigar | Trazabilidad completa para auditoría forense sin comprometer credenciales. |
| **R11** | A5, A6 | Exposición o fuga de credenciales de base de datos y servicios S2S | Valores por defecto o credenciales quemadas en el código fuente | 2 | 3 | **6 (Alto)** | **Preventivo:** Extracción obligatoria desde variables de entorno (`process.env`); el servicio rehúsa iniciar si `STEGO_DB_PASSWORD` está ausente; archivo `.env` excluido de Git vía `.gitignore`; `.env.example` solo con placeholders. *(Evidencia: `databaseConfig.js`, `.gitignore`, `docker-compose.yml`)* | 1 | 2 | **2 (Bajo)** | Mitigar | Separación absoluta entre código y configuración (Twelve-Factor App). |
| **R12** | A2 | Pérdida de trazabilidad o análisis huérfanos por fallo de BD | Responder al cliente sin haber persistido el resultado en BD | 2 | 2 | **4 (Medio)** | **Preventivo (Fail-Secure):** Si la base de datos de STEGO falla al guardar el resultado, STEGO aísla el archivo si es sospechoso pero retorna HTTP 503 `RESULT_STORAGE_UNAVAILABLE`; nunca se entrega un análisis no registrado. *(Evidencia: `steganography.controller.js`, suite `analysisFlow.test`)* | 1 | 1 | **1 (Bajo)** | Mitigar | Garantía de consistencia y auditoría incondicional. |
| **R13** | A1 | **Falsos Negativos:** Evasión del detector con texto plano o cargas pequeñas (< 10%) | La técnica Chi-cuadrado LSB asume distribución aleatoria de bits | 3 | 2 | **6 (Alto)** | **Detectivo / Transparencia:** Reconocimiento explícito del límite teórico; retorno obligatorio del campo `limitations` en cada JSON; estado `no_concluyente` con advertencia; análisis progresivo por ventanas (10%, 20%, 50%, 100%) para capturar inyecciones locales. *(Evidencia: `lsbAnalyzer.js`, `docs/teoria-esteganografia.md`, `samples/resultados.md`)* | 2 | 2 | **4 (Medio)** | **Aceptar y Mitigar** | **Límite Teórico Aceptado:** El texto plano no iguala los pares de valores (baja entropía). El riesgo se mitiga informando honestamente al analista la incertidumbre técnica (`limitations`). |
| **R14** | A1 | **Falsos Positivos:** Bloqueo erróneo de imágenes legítimas de usuarios | Umbral de anomalía demasiado sensible | 2 | 2 | **4 (Medio)** | **Detectivo / Calibración:** Umbrales calibrados empíricamente con 24 fotos reales sin alterar: puntaje máximo en originales fue 0.0143 (muy por debajo de `clean_threshold = 0.40`); zona intermedia marcada como advertencia sin cuarentena inmediata. *(Evidencia: `classifier.js`, `scripts/analyze-samples.js`, suite `classifier.test`)* | 1 | 1 | **1 (Bajo)** | Mitigar | 0 falsos positivos registrados en el conjunto de calibración real. |
| **R15** | A2 | Modificación o borrado no autorizado de registros históricos de auditoría | La aplicación posee privilegios de escritura/actualización en BD | 1 | 2 | **2 (Bajo)** | **Preventivo:** La API no expone ningún endpoint `PUT`, `PATCH` ni `DELETE` sobre análisis; diseño de tablas *append-only* a nivel de lógica de aplicación. *(Evidencia: `steganography.routes.js`, `analysisRepository.js`)* | 1 | 1 | **1 (Bajo)** | Aceptar | Se prevé a futuro limitar los privilegios del rol PostgreSQL a solo `INSERT` y `SELECT`. |
| **R16** | A1, A9 | Compromiso del host por explotación de vulnerabilidades en el contenedor | Ejecutar el proceso Node.js como superusuario (`root`) | 1 | 3 | **3 (Medio)** | **Preventivo:** Contenedor Docker configurado con usuario no privilegiado (`node:node`), init system `dumb-init` para manejo seguro de señales, y directiva `security_opt: [no-new-privileges:true]`. *(Evidencia: `stego-ms/Dockerfile`, `docker-compose.yml`)* | 1 | 1 | **1 (Bajo)** | Mitigar | Aislamiento a nivel de namespaces y capacidades del kernel de Linux. |
| **R17** | A1–A10 | Introducción de regresiones de seguridad durante el ciclo de desarrollo | Modificaciones de código sin pruebas automatizadas de seguridad | 2 | 2 | **4 (Medio)** | **Detectivo (Shift Left):** Suite de 192 pruebas automatizadas ejecutadas en memoria y en contenedor que validan escenarios unitarios, integración y pruebas negativas de seguridad (`npm test`). *(Evidencia: `stego-ms/tests/`)* | 1 | 1 | **1 (Bajo)** | Mitigar | Pruebas integradas en el pipeline de desarrollo continuo. |
| **R18** | **A10** | **Exposición de claves criptográficas y secretos en repositorios Git / GitHub** | Incluir claves privadas (`jwt_private.pem`) o credenciales en el historial de Git | 3 | 3 | **9 (Alto)** | **Preventivo / Correctivo:** (1) Aislamiento de claves de prueba (`keys/`) marcadas exclusivamente para entorno de laboratorio; (2) Inclusión de archivos sensibles en `.gitignore`; (3) Script de generación y rotación autónoma (`scripts/generate-keys.sh`); (4) Plan formal de respuesta y remediación con purga de historial (`git-filter-repo`) e invalidación masiva vía `tokenVersion`. *(Evidencia: Ver Sección 4 de este documento)* | 1 | 2 | **2 (Bajo)** | Mitigar | Riesgo controlado mediante procedimiento formal de higiene y rotación criptográfica. |
| **R19** | **A3** | **Suplantación o desincronización en la decisión de autorización de AUTH** | Aceptar la respuesta de AUTH sin verificar que corresponda al sujeto, acción y recurso | 2 | 3 | **6 (Alto)** | **Preventivo (Zero Trust estricto):** Comprobación exhaustiva en STEGO: tras recibir `200 OK` de AUTH, se valida que `response.data.action === action`, que `response.data.subject_id === req.user.id`, y que `response.data.resource_id === resourceId`; si difiere, falla seguro con HTTP 503 `AUTH_DECISION_MISMATCH`. *(Evidencia: `authClient.service.js`, `auth.middleware.js`, suite `authClient.service.test`)* | 1 | 1 | **1 (Bajo)** | Mitigar | Se cierra la brecha de confusión de autorización o retransmisión de decisiones ajenas. |
| **R20** | **A5, A1** | **Intercepción o manipulación de tráfico inter-servicios en red local (Falta de TLS/mTLS)** | Comunicación S2S y cliente-servidor en texto plano (HTTP) | 2 | 3 | **6 (Alto)** | **Preventivo:** (1) Integración en `authClient.service.js` de soporte nativo para TLS/mTLS con `https.Agent` (validación de CA, certificados y claves de cliente); (2) Aislamiento en red privada bridge de Docker (`proyecto_network`) sin exponer puertos internos al exterior; (3) Arquitectura de terminación TLS en Reverse Proxy perimetral. *(Evidencia: `authClient.service.js`, `config/index.js`, `docker-compose.yml`)* | 1 | 1 | **1 (Bajo)** | Mitigar | Canal seguro cifrado y mutuamente autenticado para despliegues de producción. |

---

## 4. Tratamiento Especial: Exposición y Gestión de Material Criptográfico en GitHub

### 4.1 Diagnóstico de la Amenaza
En proyectos académicos y de desarrollo de software seguro es común que, para facilitar la reproducibilidad de pruebas en laboratorios locales o corrección por pares, se incluyan archivos de claves en carpetas como `keys/`. Sin embargo, bajo un modelo de madurez de seguridad institucional (ASVS 5.0 V6 y NIST SP 800-57), **la inclusión de claves privadas en un repositorio público o compartido de GitHub representa una vulnerabilidad crítica de divulgación de material criptográfico**.

### 4.2 Clasificación del Material Presente en el Repositorio
1. **Material de Laboratorio/Pruebas Sintéticas:** Las claves ubicadas en `keys/jwt_private.pem` y `keys/jwt_public.pem` son pares generados de forma sintética exclusivamente para las pruebas de integración del entorno de desarrollo local y suites automatizadas de Jest (`tests/fixtures/keys`).
2. **Claves de Producción (Política de Tolerancia Cero):** Ninguna clave de producción puede ni debe residir jamás en el repositorio Git. Toda clave productiva debe ser generada fuera del repositorio e inyectada mediante mecanismos seguros de infraestructura.

### 4.3 Procedimiento de Higiene y Rotación Criptográfica
Para garantizar que la infraestructura sea robusta e independiente de cualquier clave presente en el repositorio, se implementa el siguiente procedimiento:

1. **Generación Local Fuera de Git:**
   El proyecto incluye el script ejecutable [`scripts/generate-keys.sh`](file:///c:/Users/alejo/OneDrive/Documentos/SEPTIMO%20SEMESTRE/SOFTWARE%20SEGURO/P1/Proyecto_1P_SS/scripts/generate-keys.sh) que genera un par nuevo y único de claves RSA de 2048/4096 bits mediante OpenSSL:
   ```bash
   ./scripts/generate-keys.sh
   ```
2. **Inyección en Tiempo de Ejecución (Secret Managers):**
   En entornos de producción (Docker Swarm, Kubernetes o Cloud), las claves se gestionan mediante:
   - **Secret Managers:** HashiCorp Vault, AWS Secrets Manager o Azure Key Vault.
   - **Docker / Kubernetes Secrets:** Montados como volúmenes en memoria RAM (`tmpfs`) de solo lectura (`:ro`) en la ruta `/run/secrets/jwt_private.pem`, con permisos `0400` y propiedad del usuario no-root `node`.
   - **Variables de Entorno Cifradas:** Inyección de `JWT_PRIVATE_KEY` y `JWT_PUBLIC_KEY` directamente en el proceso sin persistencia en disco.

### 4.4 Protocolo de Respuesta ante Incidentes de Filtración de Claves (Incident Response)
Si se detecta que una clave privada utilizada en producción fue accidentalmente confirmada y subida a GitHub, se ejecuta el siguiente plan de respuesta a incidentes en 4 fases:

1. **Fase 1 — Revocación Criptográfica e Invalidación Inmediata de Sesiones:**
   - No se espera a la expiración natural del JWT (`exp`).
   - Se incrementa el contador `tokenVersion` en la base de datos de identidades (`user_db`), lo que invalida instantáneamente todas las sesiones y tokens emitidos con la clave comprometida (mecanismo ya integrado en el servicio AUTH de NestJS).
   - Se genera inmediatamente un nuevo par de claves RSA (`generate-keys.sh`) y se distribuye la nueva clave pública a STEGO.

2. **Fase 2 — Purga Forense del Historial de Git (Secret Scrubbing):**
   - Un simple commit que elimine el archivo no destruye el secreto en el historial de Git (`git log`).
   - Se utiliza la herramienta oficial recomendada por GitHub: `git-filter-repo` o `BFG Repo-Cleaner`:
     ```bash
     # Purga completa de los blobs de claves de todo el árbol histórico
     git filter-repo --invert-paths --path keys/jwt_private.pem
     # Forzar actualización de ramas y etiquetas en el repositorio remoto
     git push origin --force --all
     git push origin --force --tags
     ```
   - Se notifica a GitHub Support para limpiar la caché de referencias huérfanas en los servidores de GitHub.

3. **Fase 3 — Auditoría Forense Retrospectiva:**
   - Se inspeccionan las bitácoras de auditoría de STEGO (`accessLog` y `audit.js`) y de AUTH en busca de peticiones sospechosas realizadas durante la ventana temporal de exposición.
   - Verificación de hashes SHA-256 analizados y consultas a resultados por usuarios no autorizados.

4. **Fase 4 — Prevención Shift-Left en CI/CD:**
   - Se configuran herramientas de escaneo estático de secretos previas al commit:
     - **Pre-commit hooks:** Configuración de `gitleaks` o `trufflehog` para escanear el buffer de Git antes de permitir `git commit`.
     - **GitHub Secret Scanning & Push Protection:** Bloqueo automático en el servidor de cualquier push que contenga patrones `-----BEGIN RSA PRIVATE KEY-----` o `-----BEGIN PRIVATE KEY-----`.

---

## 5. Tratamiento Sistemático de las Limitaciones del Detector LSB (Falsos Negativos)

El feedback de la evaluación reconoce con precisión científica que el detector presenta limitaciones frente a **texto plano** y **cargas pequeñas (< 10%)**. La presente sección detalla la justificación teórica y el tratamiento del riesgo residual:

### 5.1 Causa Matemática de los Falsos Negativos en Texto Plano
1. **Hipótesis del Test Chi-cuadrado (Westfeld & Pfitzmann):** El análisis de Pares de Valores (Pairs of Values - PoV) asume que la incrustación esteganográfica sustituye los LSBs por una secuencia **pseudoaleatoria de alta entropía** (típicamente información cifrada o comprimida con $H \approx 8$ bits/byte). Esta aleatoriedad fuerza a que la frecuencia de los valores pares $2k$ y los impares $2k+1$ converja hacia la media aritmética del par.
2. **Asimetría del Texto Plano (ASCII/UTF-8):** En un texto en lenguaje natural sin cifrar:
   - El bit más significativo (MSB) de cada byte ASCII es siempre `0` ($0\text{x}00 - 0\text{x}7\text{F}$).
   - La distribución de caracteres es altamente asimétrica (predominio de vocales y consonantes comunes; el espacio `' '` es `0x20` = `00100000_2`, con casi todos los bits en 0).
   - Como resultado, la carga no iguala los pares de valores, sino que introduce un sesgo no uniforme que no desplaza la distribución hacia la hipótesis nula del Chi-cuadrado.
3. **Cargas Pequeñas (< 10% de la capacidad):** Una inyección en un porcentaje reducido de la imagen deja el 90% restante intacto. En el cálculo global, la varianza natural de los píxeles no alterados diluye el impacto estadístico local por debajo del umbral de significancia ($\alpha = 0.05$).

### 5.2 Estrategia de Tratamiento: Aceptación Justificada y Defensa en Profundidad
- **Transparencia en el Contrato de la API:** Cada respuesta HTTP 200 incluye contractualmente el campo `limitations`, advirtiendo explícitamente:
  > *"Resultado indicativo, no concluyente: No se detectaron indicios con el análisis estadístico LSB. Esto no descarta datos ocultos con otras técnicas (LSB matching, cargas pequeñas o de baja entropía como texto plano, canal alfa, datos fuera de los píxeles)."*
- **Análisis Progresivo por Ventanas:** El motor no solo calcula el Chi-cuadrado global, sino que analiza ventanas progresivas (10%, 20%, 50%, 100%) para detectar inyecciones secuenciales concentradas al inicio del archivo (`chi_square_window_fraction`).
- **Defensa en Profundidad:** Se clasifica como un **control detectivo de primera línea**, no como un sistema de prevención perimetral absoluto. Los adversarios reales emplean criptografía en sus canales encubiertos, lo que restaura la alta entropía y hace que el detector Chi-cuadrado sea altamente efectivo (detectando el 100% de cargas de 50% y 100% en las pruebas de calibración).

---

## 6. Brechas de Seguridad Residuales y Estado de Atención

| ID | Brecha Identificada | Estado Tras la Actualización | Acción Implementada / Prevista |
|---|---|---|---|
| **B1** | STEGO enviaba `X-Service-Credential`, pero no validaba la correlación de la decisión | **RESUELTO** | STEGO ahora valida exhaustivamente que `subject_id`, `action` y `resource_id` de la respuesta coincidan exactamente con la solicitud. Si hay discrepancia, falla seguro con 503. |
| **B2** | Ausencia de canal TLS/mTLS en desarrollo local | **RESUELTO EN CÓDIGO** | `authClient.service.js` implementa `https.Agent` con soporte para CA institucional, certificados y llaves de cliente mTLS. Aislamiento perimetral en red bridge de Docker. |
| **B3** | Exposición de claves de prueba en el repositorio de GitHub | **DOCUMENTADO Y CONTROLADO** | Se formaliza el Procedimiento de Higiene y Rotación Criptográfica (§4) y se delimita que las claves del repo son sintéticas de prueba. |
| **B4** | Ausencia de Rate Limiting en STEGO | **EN PLAN DE MEJORA** | Se prevé añadir middleware de limitación por token/IP (`express-rate-limit`) similar al throttler de AUTH. |
| **B5** | Registros no estrictamente *append-only* en PostgreSQL | **EN PLAN DE MEJORA** | Se prevé crear un rol de base de datos restringido exclusivamente a privilegios `INSERT` y `SELECT` en la tabla `analysis_results`. |

---

## 7. Conclusión de la Evaluación de Riesgos

El microservicio STEGO opera bajo un nivel de **Riesgo Residual Bajo (Aceptable)** en todas sus operaciones críticas:
- La superficie de ataque de ingestión de imágenes está blindada mediante validación en profundidad (Magic Bytes, dimensiones, SHA-256 y eliminación forzada de temporales).
- La arquitectura Zero Trust garantiza que ningún token vencido, revocado o manipulado pueda procesar análisis, y la nueva validación exhaustiva de decisiones impide ataques de confusión o relay de autorización.
- Las limitaciones estadísticas del algoritmo LSB Chi-cuadrado están matemáticamente justificadas, acotadas y comunicadas con transparencia técnica en cada salida del sistema.
