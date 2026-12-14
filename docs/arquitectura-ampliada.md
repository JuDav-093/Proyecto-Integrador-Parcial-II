# Diagramas de la ampliación

## Arquitectura de microservicios

```mermaid
flowchart LR
    client["Cliente HTTP"] -->|"127.0.0.1:8080"| gateway["API Gateway Nginx"]
    subgraph services["Red de servicios"]
        gateway --> auth["AUTH · NestJS :3001"]
        gateway --> stego["STEGO · Express :4000"]
        gateway --> audit["AUDIT · FastAPI :8000"]
    end
    auth --> authdb[("user_db · PostgreSQL")]
    stego --> stegodatabase[("stego_db · PostgreSQL")]
    stego --> storage[("Volúmenes STEGO<br/>Temporal y cuarentena")]
    audit --> auditdb[("audit_db · PostgreSQL")]
    migrate["Contenedor de migración Alembic"] --> auditdb
    classDef entry fill:#E7F6EC,stroke:#8BCB9F,color:#1B1F24
    classDef service fill:#EEF4FF,stroke:#9DB8F2,color:#1B1F24
    classDef data fill:#F3EEFF,stroke:#B9A6F0,color:#1B1F24
    class client,gateway entry
    class auth,stego,audit,migrate service
    class authdb,stegodatabase,storage,auditdb data
```

Cada PostgreSQL escucha en el puerto 5432 de su propia red interna. Nginx publica el único puerto del Compose principal.

## Comunicación entre servicios

```mermaid
flowchart LR
    stego["STEGO"] -->|"Consulta RBAC · credencial STEGO → AUTH"| auth["AUTH"]
    audit["AUDIT"] -->|"Consulta audit.read · credencial AUDIT → AUTH"| auth
    auth -->|"Eventos · credencial AUTH → AUDIT"| audit
    stego -->|"Eventos · credencial STEGO → AUDIT"| audit
    classDef service fill:#EEF4FF,stroke:#9DB8F2,color:#1B1F24
    class stego,auth,audit service
```

Cada enlace REST usa una credencial propia y propaga el encabezado `X-Request-ID`.

## Secuencia de autenticación y auditoría

```mermaid
sequenceDiagram
    participant C as Cliente
    participant G as Nginx
    participant A as AUTH
    participant U as user_db
    participant T as AUDIT
    participant D as audit_db
    C->>G: POST /api/v1/auth/login
    G->>A: Credenciales y X-Request-ID generado
    A->>U: Buscar usuario, estado y roles
    U-->>A: Datos de autenticación
    alt Credenciales válidas
        A->>A: Verificar Argon2id y firmar JWT RS256
        A->>T: Envío asíncrono LOGIN_SUCCESS con credencial de servicio
        A-->>G: 200 y JWT
    else Credenciales inválidas
        A->>T: Envío asíncrono LOGIN_FAILED con credencial de servicio
        A-->>G: 401
    end
    G-->>C: Respuesta y X-Request-ID
    T->>D: Insertar evento o reconocer duplicado
    D-->>T: Resultado de la transacción
```

## Secuencia de análisis y auditoría

```mermaid
sequenceDiagram
    participant C as Cliente
    participant G as Nginx
    participant S as STEGO
    participant A as AUTH
    participant T as AUDIT
    participant D as stego_db
    C->>G: POST /api/steganography/analyze con JWT e imagen
    G->>S: Multipart, JWT y X-Request-ID generado
    S->>S: Validar JWT RS256
    S->>A: Verificar acción con JWT, credencial y mismo X-Request-ID
    A->>T: AUTHORIZATION_GRANTED, ACCESS_DENIED o TOKEN_REJECTED
    A-->>S: Decisión dinámica
    alt Permiso concedido
        S->>S: Recibir y validar imagen
        opt Archivo recibido por el servicio
            S->>T: FILE_RECEIVED
        end
        alt Imagen válida
            S->>T: ANALYSIS_STARTED
            S->>S: Ejecutar motor LSB
            opt Indicios sospechosos
                S->>T: STEGANOGRAPHY_DETECTED
            end
            S->>D: Intentar persistir el resultado
            opt La política requiere cuarentena
                S->>S: Aplicar política de cuarentena
                S->>T: FILE_QUARANTINED o QUARANTINE_FAILED
            end
            S->>T: ANALYSIS_COMPLETED o ANALYSIS_FAILED
        else Imagen rechazada por STEGO
            S->>T: FILE_REJECTED
        end
    else Permiso denegado
        S->>T: ACCESS_DENIED
    end
    S-->>G: Resultado o error
    G-->>C: Respuesta y X-Request-ID
```

## Modelo entidad-relación de audit_db

```mermaid
erDiagram
    AUDIT_EVENTS {
        uuid id PK
        varchar service
        varchar event_type
        uuid user_id "Opcional"
        uuid resource_id "Opcional"
        varchar severity
        varchar status
        uuid correlation_id
        jsonb metadata
        timestamptz occurred_at
        timestamptz created_at
    }
```

Los UUID de usuario y recurso son referencias lógicas. La base de auditoría conserva una tabla independiente con índices por fecha, tipo, servicio, severidad, estado, usuario y correlación.
