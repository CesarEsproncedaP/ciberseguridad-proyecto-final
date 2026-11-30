# DAuto: proyecto final de Ciberseguridad (Equipo 5)

> Informe técnico completo: [README principal](../README.md).

Evaluación y protección de una aplicación web para **DAuto**, una agencia de autos ficticia. El proyecto tiene dos partes:

- **Parte A:** demostrar y corregir SQL Injection, XSS almacenado e IDOR/BOLA en una aplicación de laboratorio en Python y Flask.
- **Parte B:** una mejora de **monitoreo y detección** (Opción B) en dos capas: la aplicación Flask y el equipo Windows donde viven los datos y respaldos de DAuto.

> ⚠️ **Aplicación de laboratorio.** La versión inicial (commit `53a6f60`) tenía vulnerabilidades intencionales. Úsala solo en `localhost` y con datos ficticios. En ningún momento se atacó el sitio real de DAuto.

**Equipo:** César Julián Espronceda Pantoja · Daniel Alejandro González Salazar · Diego Villarreal Martínez

**Docente:** Francisco Gómez Rubio · Universidad Tecmilenio · Noviembre de 2026

## Contenido

- [Resultados](#resultados)
- [Cómo ejecutar la aplicación](#cómo-ejecutar-la-aplicación)
- [Pruebas y validación](#pruebas-y-validación)
- [Monitoreo y detección](#monitoreo-y-detección-parte-b)
- [Estructura del repositorio](#estructura-del-repositorio)
- [Flujo de trabajo](#flujo-de-trabajo)
- [Entregables](#entregables)

## Resultados

### Parte A: vulnerabilidades corregidas

| Vulnerabilidad | Endpoint | Corrección | Antes → después | PR |
|---|---|---|---|---|
| SQL Injection (A03, CWE-89) | `GET /search` | Consulta parametrizada (`?`), escape de `%` y `_`, límite de 100 caracteres | `UNION` devolvía usuarios con hash y pedidos con dirección → sin resultados. ZAP: 1 alerta High → 0 | #3, #6 |
| XSS almacenado (A03, CWE-79) | Reseñas en `/vehicle/<id>` | Quitar `\|safe` en `templates/vehicle.html` para volver al escape automático de Jinja | El comentario se interpretaba como HTML → la respuesta muestra `&lt;`, `&gt;`, `&amp;` | #4 |
| IDOR/BOLA (A01, API1:2023, CWE-639) | `GET /orders/<id>` | Validar que el pedido sea del usuario de la sesión (excepto el rol admin) | alice veía los pedidos de bob (200) → 403 | #1 |

Detalle y evidencias de SQLi: [`parte-a/sqli/README.md`](../parte-a/sqli/README.md). IDOR: hallazgo en [`parte-a/idor/notes.txt`](../parte-a/idor/notes.txt) y capturas en [`parte-a/idor/evidencias/`](../parte-a/idor/evidencias/).

### Parte B: monitoreo y detección

Evidencias del equipo Windows: [`parte-b/mejora-host/evidencias/`](../parte-b/mejora-host/evidencias/).

| Capa | Qué se implementó | Resultado de la prueba |
|---|---|---|
| Aplicación | Registro estructurado `security-events.jsonl`, respuestas 401/403/429, límite de 5 intentos de login por IP en 60 s y el detector `alerta.py` | Cinco 401 y luego un 429 con `Retry-After`. `SECURITY_ALERT` con 7 eventos de un mismo origen en 10 minutos |
| Equipo Windows | Auditoría de errores (`auditpol` y SACL sobre `datos` y `respaldos`) y el detector `deteccion.ps1` para los eventos 4625 y 4656 | 6 eventos 4656 y 4 eventos 4625 en la ventana de prueba. Alerta de 10 eventos guardada en `alertas.log` |

## Cómo ejecutar la aplicación

Requisitos: Python 3.10 o superior (o Docker).

**Windows (PowerShell)**

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

**macOS o Linux**

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python app.py
```

**Docker**

```bash
docker compose up --build
```

Después abre http://127.0.0.1:5000. Con Docker, el puerto solo se publica en `127.0.0.1`.

La base de datos `lab.db` se crea sola la primera vez con datos ficticios: 3 usuarios, 8 vehículos y 4 pedidos. Las cuentas de laboratorio están en [`init_db.py`](../init_db.py). Para reiniciar los datos, borra `lab.db` y vuelve a arrancar la app.

### Endpoints

| Ruta | Método | Requiere sesión | Descripción |
|---|---|---|---|
| `/` | GET | No | Catálogo de vehículos |
| `/login` | GET, POST | No | Inicio de sesión (máximo 5 intentos por IP en 60 s) |
| `/logout` | GET | No | Cierre de sesión |
| `/search?q=` | GET | No | Búsqueda de vehículos |
| `/vehicle/<id>` | GET | No | Ficha del vehículo y reseñas |
| `/vehicle/<id>/review` | POST | Sí | Publicar una reseña |
| `/my-orders` | GET | Sí | Pedidos del usuario |
| `/orders/<id>` | GET | Sí | Detalle de un pedido (solo del propietario o de admin) |

## Pruebas y validación

**Prueba automática de SQL Injection.** Repite los ataques con el cliente de pruebas de Flask, así que no necesita la app corriendo:

```bash
python parte-a/sqli/test_sqli.py
```

Resultado esperado: `Ran 4 tests ... OK`. Contra la versión vulnerable fallan 6 comprobaciones.

**OWASP ZAP.** Se usó ZAP 2.17.1 con un escaneo general (spider tradicional) y escaneos activos dirigidos:

- `/search`: con una política que solo usa las reglas de SQL Injection.
- `/orders/<id>`: con el Fuzzer, recorriendo los ids del 1 al 6 con la sesión de alice.

Los reportes y capturas están en las carpetas de evidencias (`parte-a/sqli/evidencias/`, `parte-a/idor/evidencias/` y `parte-b/mejora-host/evidencias/`) y en el informe técnico.

## Monitoreo y detección (Parte B)

### Capa de aplicación

Flask conserva `app.log` (texto) y escribe los eventos de seguridad en `security-events.jsonl`, con hora UTC, evento, estado HTTP, `request_id`, usuario, IP, método y ruta. No guarda contraseñas, cookies ni cuerpos de solicitud.

Para buscar alertas después de generar eventos:

```bash
python parte-b/mejora-app/alerta.py
```

Opciones: `--log`, `--window-minutes` (10 por defecto) y `--threshold` (3 por defecto). El script termina con código 0 si no hay alertas, 1 si emite una y 2 si hay un error. Más detalle en [`parte-b/mejora-app/README.md`](../parte-b/mejora-app/README.md).

### Capa del equipo Windows

Configuración previa, en PowerShell como administrador. Se usan GUID porque los nombres de las subcategorías cambian según el idioma de Windows:

```powershell
# Auditoría de errores: Sistema de archivos, Inicio de sesión y Manipulación de identificadores
auditpol /set /subcategory:"{0CCE921D-69AE-11D9-BED3-505054503030}" /failure:enable
auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /failure:enable
auditpol /set /subcategory:"{0CCE9223-69AE-11D9-BED3-505054503030}" /failure:enable

# Regla de auditoría de errores sobre la carpeta de datos (repetir para la de respaldos)
$sid = New-Object System.Security.Principal.SecurityIdentifier("S-1-1-0")
$r = New-Object System.Security.AccessControl.FileSystemAuditRule($sid,"FullControl","ContainerInherit,ObjectInherit","None","Failure")
$acl = Get-Acl C:\DAutoLab\datos; $acl.AddAuditRule($r); Set-Acl C:\DAutoLab\datos $acl
```

Ejecución del detector:

```powershell
powershell -ExecutionPolicy Bypass -File parte-b\mejora-host\deteccion.ps1
```

El script cuenta los eventos 4625 (inicio de sesión fallido) y 4656 (solicitud de acceso a un objeto) de los últimos 10 minutos. Con 3 o más, muestra la alerta y la agrega a `C:\DAutoLab\alertas.log`.

### Limitaciones conocidas

- Los dos detectores se ejecutan a mano. Lo recomendable es programarlos y mandar las alertas a un SIEM.
- El límite de login es por IP, así que no debe ser el único control de autenticación en producción.
- La auditoría del equipo solo cubre las carpetas `datos` y `respaldos`.

## Estructura del repositorio

```
├── app.py                 Aplicación Flask (versión corregida)
├── security_events.py     Registro estructurado y límite de intentos de login
├── init_db.py             Crea lab.db con datos ficticios
├── templates/             Plantillas HTML (Jinja)
├── docs/                  Informe técnico en PDF
├── requirements.txt
├── Dockerfile, docker-compose.yml
├── parte-a/
│   ├── sqli/              README, evidencias (capturas, logs, ZAP) y test_sqli.py
│   ├── xss/
│   └── idor/              Hallazgo documentado y evidencias (capturas)
└── parte-b/
    ├── mejora-app/        alerta.py y su README
    └── mejora-host/       deteccion.ps1 y evidencias (capturas)
```

Archivos generados al ejecutar, que no se suben (`.gitignore`): `lab.db`, `app.log`, `security-events.jsonl` y `venv/`.

## Flujo de trabajo

Cada corrección se hizo en su propia rama (`fix-sqli`, `fix-xss`, `fix-idor`, `parte-b/mejora-app` y `mejora-host`) y entró a `main` por pull request, para no pisar `app.py`. Las correcciones se validaron juntas sobre `main` después del merge.

## Entregables

1. **Informe técnico en PDF** ([`docs/Informe_Tecnico_DAuto_Equipo5.pdf`](Informe_Tecnico_DAuto_Equipo5.pdf)): contexto de la organización, las tres vulnerabilidades con sus correcciones y evidencias, la mejora de monitoreo, la evaluación de resultados, la respuesta a incidentes, la relación con marcos de referencia (OWASP, ISO/IEC 27001:2022, NIST CSF 2.0 y MITRE ATT&CK) y las conclusiones.
2. **Este repositorio:** código, configuraciones, pruebas, evidencias e instrucciones de ejecución.
3. **Presentación ejecutiva** de 17 láminas.

## Seguridad y datos

- Todos los datos son ficticios. Las IP de los eventos de ejemplo usan rangos reservados para documentación (`192.0.2.0/24`).
- No se publican credenciales reales, llaves ni datos personales. Las únicas cuentas son las de laboratorio de `init_db.py`.
- En producción, define `SECRET_KEY` como variable de entorno: la clave por defecto de `app.py` es solo para laboratorio.
