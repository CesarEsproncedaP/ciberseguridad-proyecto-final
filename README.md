<p align="center">
  <img src="docs/img/logo_w.png" height="70" alt="Tecmilenio">
</p>

# Proyecto final · Informe técnico — DAuto

**Universidad Tecmilenio** · Ciberseguridad · Docente: Francisco Gómez Rubio · **Equipo 5**

| Integrantes | Matrícula |
|---|---|
| César Julián Espronceda Pantoja | AL07040765 |
| Daniel Alejandro González Salazar | AL07076433 |
| Diego Villarreal Martínez | AL07064821 |

*30 de noviembre del 2026*

> Este README es el informe técnico completo. Existe también en PDF: [docs/Informe_Tecnico_DAuto_Equipo5.pdf](docs/Informe_Tecnico_DAuto_Equipo5.pdf).
> Estructura del repositorio, ramas y carpetas de evidencias: [docs/GUIA_DEL_PROYECTO.md](docs/GUIA_DEL_PROYECTO.md).

## Índice

- [Introducción](#introducción)
- [Contexto de la organización (Actividad 6)](#contexto-de-la-organización-actividad-6)
  - [Actividad e industria de la organización](#actividad-e-industria-de-la-organización)
  - [Servicios y datos críticos](#servicios-y-datos-críticos)
  - [Escenario de ransomware y riesgos principales](#escenario-de-ransomware-y-riesgos-principales)
  - [Controles implementados en el avance](#controles-implementados-en-el-avance)
  - [Medidas que quedaron como propuestas](#medidas-que-quedaron-como-propuestas)
- [Preparación del entorno (Actividad 1)](#preparación-del-entorno-actividad-1)
  - [Entorno de pruebas](#entorno-de-pruebas)
  - [Endpoints disponibles](#endpoints-disponibles)
  - [Configuración de OWASP ZAP](#configuración-de-owasp-zap)
  - [Repositorio en GitHub](#repositorio-en-github)
- [Parte A: Vulnerabilidades de la aplicación (Actividades 2, 3 y 4)](#parte-a-vulnerabilidades-de-la-aplicación-actividades-2-3-y-4)
  - [SQL Injection en la búsqueda](#sql-injection-en-la-búsqueda)
  - [XSS almacenado en reseñas](#xss-almacenado-en-reseñas)
  - [IDOR/BOLA en pedidos](#idorbola-en-pedidos)
- [Análisis de registros (Actividad 5)](#análisis-de-registros-actividad-5)
  - [Cronología de la aplicación](#cronología-de-la-aplicación)
  - [Evidencia del detector](#evidencia-del-detector)
  - [Registro del host Windows](#registro-del-host-windows)
  - [Correlación y hallazgos](#correlación-y-hallazgos)
  - [Registros del control de acceso (IDOR)](#registros-del-control-de-acceso-idor)
- [Parte B: Mejora de monitoreo y detección (Actividad 7)](#parte-b-mejora-de-monitoreo-y-detección-actividad-7)
  - [Capa de aplicación](#capa-de-aplicación)
  - [Capa del equipo Windows](#capa-del-equipo-windows)
- [Actividad 8: Evaluación de resultados](#actividad-8-evaluación-de-resultados)
  - [Riesgo que motivó la mejora](#riesgo-que-motivó-la-mejora)
  - [Situación inicial](#situación-inicial)
  - [Solución implementada](#solución-implementada)
  - [Pruebas realizadas](#pruebas-realizadas)
  - [Resultados obtenidos](#resultados-obtenidos)
  - [Limitaciones y riesgos pendientes](#limitaciones-y-riesgos-pendientes)
- [Actividad 9: Respuesta a incidentes](#actividad-9-respuesta-a-incidentes)
  - [Escenario](#escenario)
  - [Roles](#roles)
  - [Procedimiento por etapas](#procedimiento-por-etapas)
  - [Relación con el escenario de ransomware: probado contra recomendado](#relación-con-el-escenario-de-ransomware-probado-contra-recomendado)
- [Relación con marcos de referencia](#relación-con-marcos-de-referencia)
- [Conclusiones](#conclusiones)

---

## Introducción

Este informe integra el trabajo del Equipo 5 en la segunda etapa del proyecto de Ciberseguridad sobre DAuto, una agencia de autos ficticia. En el avance trabajamos los riesgos, los accesos, la protección de datos y los respaldos de la organización. En esta etapa evaluamos la aplicación web: demostramos y corregimos SQL Injection, Cross-Site Scripting e IDOR/BOLA en una aplicación de laboratorio en Python y Flask, y desarrollamos una mejora de monitoreo y detección (Opción B) en la aplicación y en el equipo Windows donde viven los datos de DAuto.

Todas las pruebas se hicieron en 127.0.0.1 con datos ficticios. En ningún momento se atacó el sitio real de DAuto. El código, las evidencias y las pruebas automáticas están en el repositorio del equipo: https://github.com/CesarEsproncedaP/ciberseguridad-proyecto-final

Las figuras están numeradas de corrido en todo el informe.

## Contexto de la organización (Actividad 6)

### Actividad e industria de la organización

DAuto es una agencia de autos ficticia que opera un portal web para el sector de comercio automotriz. El portal permite consultar el catálogo de vehículos, iniciar sesión según el rol y dar seguimiento a los pedidos de compra. En el avance la aplicación se trabajó como un servicio Node + Express con frontend en React y base de datos SQLite, con tres roles de aplicación (admin, concesionaria y comprador), y se levantó en contenedor Docker. Para esta segunda etapa usamos una réplica de laboratorio en Flask con las mismas funciones principales: catálogo, búsqueda, reseñas y pedidos.

Internamente se definieron tres perfiles con permisos mínimos, que se usan igual en todo el proyecto: TI (administración técnica), vendedor (personal operativo) y gerente (consulta y supervisión).

### Servicios y datos críticos

| **Activo**                        | **Qué contiene o qué hace**                                          | **Por qué es crítico**                                                               |
|-----------------------------------|----------------------------------------------------------------------|--------------------------------------------------------------------------------------|
| Portal web (catálogo y búsqueda)  | Muestra vehículos, precios y fichas.                                 | Es el canal de venta. Si se cae o se altera, se detienen las ventas.                 |
| Autenticación por roles           | Inicio de sesión de clientes y personal.                             | Controla quién ve pedidos y datos internos.                                          |
| Base de datos (dauto.db / lab.db) | Usuarios con hash de contraseña, vehículos, pedidos y reseñas.       | Es el activo principal del escenario de ransomware: sin ella no hay operación.       |
| Pedidos de clientes               | Nombre del cliente, vehículo, monto, dirección de entrega y estatus. | Son datos personales y comerciales. Su fuga afecta a los clientes y a la reputación. |
| Respaldos                         | Copia cifrada de la base (7-Zip AES-256) en carpeta local y en S3.   | Es lo único que permite recuperar la operación sin pagar un rescate.                 |
| Carpetas de trabajo (C:\DAutoLab) | datos, respaldos, inventario y reportes.                             | Son el objetivo directo de un ransomware en el equipo.                               |

### Escenario de ransomware y riesgos principales

El escenario del avance es un ransomware que entra con una cuenta comprometida o por una aplicación vulnerable, busca la base de datos y los respaldos, los cifra o los borra y pide un rescate. Los riesgos principales que identificamos fueron:

| **Amenaza**                             | **Activo**                     | **Vulnerabilidad observada**                                 |
|-----------------------------------------|--------------------------------|--------------------------------------------------------------|
| Ransomware cifra la base de datos       | dauto.db                       | Archivo único en el mismo equipo, sin copia fuera de él.     |
| Acceso indebido de una cuenta operativa | Datos y respaldos              | Permisos amplios por defecto en las carpetas.                |
| Robo o filtración de un respaldo        | Copias de la base              | Una copia sin cifrar se puede leer en cualquier equipo.      |
| Cuenta privilegiada de TI comprometida  | Cuenta ti_dauto y acceso a AWS | Sin segundo factor de autenticación.                         |
| Borrado o alteración de respaldos       | Respaldos en S3                | Una cuenta con permisos amplios puede borrar o sobrescribir. |
| Pérdida de la contraseña de cifrado     | Respaldo cifrado               | No hay llave de recuperación.                                |

Los niveles se calcularon con la metodología OWASP Risk Rating. La probabilidad es el promedio de ocho factores de 0 a 9: cuatro del agente de amenaza (habilidad, motivo, oportunidad y tamaño del grupo) y cuatro de la vulnerabilidad (facilidad de descubrirla, facilidad de explotarla, qué tan conocida es y qué tan probable es detectarla). El impacto es el promedio del impacto técnico en confidencialidad, integridad, disponibilidad y trazabilidad. Cada valor se clasifica como bajo (0 a menos de 3), medio (3 a menos de 6) o alto (6 a 9), y el nivel final sale de cruzar probabilidad e impacto en la matriz de OWASP. El nivel inherente es el de antes de los controles del avance. El residual es el que queda después de ellos.

| **Amenaza**                             | **Probabilidad** | **Impacto** | **Nivel inherente** | **Nivel residual**                                                            |
|-----------------------------------------|------------------|-------------|---------------------|-------------------------------------------------------------------------------|
| Ransomware cifra la base de datos       | 7.5 (alta)       | 8.0 (alto)  | **Crítico**         | Alto: el respaldo en S3 ya se restauró, pero la detección sigue siendo manual |
| Acceso indebido de una cuenta operativa | 6.1 (alta)       | 5.5 (medio) | **Alto**            | Medio: permisos mínimos con icacls y accesos denegados auditados (4656)       |
| Robo o filtración de un respaldo        | 5.8 (media)      | 4.3 (medio) | **Medio**           | Bajo: la copia está cifrada con AES-256 y SSE-S3                              |
| Cuenta privilegiada de TI comprometida  | 6.9 (alta)       | 8.5 (alto)  | **Crítico**         | Alto: MFA pendiente, aunque los logins fallidos ya se auditan (4625)          |
| Borrado o alteración de respaldos       | 5.5 (media)      | 6.3 (alto)  | **Alto**            | Medio: versionado y retención de 90 días. Object Lock pendiente               |
| Pérdida de la contraseña de cifrado     | 4.0 (media)      | 3.3 (medio) | **Medio**           | Medio: falta el procedimiento de custodia                                     |

*Factores usados en el cálculo (0 a 9). Agente: habilidad, motivo, oportunidad y tamaño. Vulnerabilidad: descubrimiento, explotación, conocimiento y detección. Impacto: confidencialidad, integridad, disponibilidad y trazabilidad.*

| **Amenaza**                             | **Agente** | **Vulnerabilidad** | **Impacto** |
|-----------------------------------------|------------|--------------------|-------------|
| Ransomware cifra la base de datos       | 5, 9, 7, 9 | 7, 5, 9, 9         | 7, 9, 9, 7  |
| Acceso indebido de una cuenta operativa | 3, 4, 9, 4 | 7, 7, 6, 9         | 7, 5, 3, 7  |
| Robo o filtración de un respaldo        | 4, 7, 5, 6 | 5, 7, 4, 8         | 9, 1, 0, 7  |
| Cuenta privilegiada de TI comprometida  | 6, 8, 7, 9 | 6, 5, 6, 8         | 9, 9, 9, 7  |
| Borrado o alteración de respaldos       | 6, 7, 4, 6 | 4, 5, 4, 8         | 2, 9, 7, 7  |
| Pérdida de la contraseña de cifrado     | 1, 1, 9, 4 | 3, 5, 1, 8         | 0, 3, 9, 1  |

Los dos riesgos críticos, el ransomware y la cuenta de TI comprometida, son los que guían la mejora de la Parte B y el procedimiento de la Actividad 9. Los dos siguen en nivel alto porque su principal control pendiente es detectar y frenar el acceso a tiempo.

En el avance también se probaron tres herramientas sobre una copia local en 127.0.0.1. Con Nmap, de ocho puertos revisados solo el 3000 aceptó conexiones y los otros siete estaban cerrados. Con GoPhish, la campaña de prueba con una persona ficticia registró un envío y un clic controlado, y no recibió ninguna contraseña. Con Wireshark se capturaron 36 paquetes en loopback y el contenido HTTP se leyó completo, por lo que la entrada pública debe ir por HTTPS.

En esta segunda etapa se suma un riesgo que el avance no cubría: la propia aplicación web. Una inyección SQL, un XSS o un control de acceso roto permiten leer o alterar la base de datos aunque los permisos del equipo y los respaldos estén bien configurados.

### Controles implementados en el avance

| **Control**                                                             | **Cómo se comprobó**                                                                                                       |
|-------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------|
| Tres perfiles con permisos mínimos (grupos locales e icacls)            | Cada perfil tuvo un acceso permitido y uno denegado. Por ejemplo, vendedor1 recibió “Acceso denegado” en la carpeta datos. |
| Cifrado AES-256 de la base con 7-Zip (nombres de archivo incluidos)     | Con una contraseña incorrecta, 7-Zip responde “Wrong password”.                                                            |
| Respaldo en un bucket de S3 con versionado, SSE-S3 y sin acceso público | Carga correcta y propiedades del bucket verificadas.                                                                       |
| Retención de 90 días con regla de ciclo de vida                         | Regla retencion-90-dias habilitada.                                                                                        |
| Restauración probada                                                    | Se descargó el respaldo de S3, se descifró y el hash SHA256 coincidió con el original (True).                              |

### Medidas que quedaron como propuestas

- **MFA para accesos privilegiados:** el Learner Lab no permite administrar IAM y Windows 11 Home no ofrece segundo factor para cuentas locales.

- **Roles IAM (TI, gerente y vendedor):** quedaron diseñados en JSON, porque el laboratorio negó iam:CreateRole.

- **SSE-KMS y Object Lock en S3:** para proteger los respaldos contra borrado por un atacante con permisos.

- **Respaldo diario programado:** en el laboratorio el respaldo y la subida fueron manuales.

- **Arquitectura en la nube:** instancia privada detrás de un balanceador y acceso administrativo por Systems Manager, sin SSH ni RDP.

- **Custodia de la contraseña de cifrado:** con una copia bajo resguardo, porque no existe llave de recuperación.

## Preparación del entorno (Actividad 1)

En esta fase dejé listo el entorno para que los tres trabajáramos sobre la misma aplicación, que corresponde a la Actividad 1 y al Entregable 2 (repositorio de GitHub).

### Entorno de pruebas

Creé un entorno virtual de Python (venv) dentro de la carpeta del proyecto, instalé Flask con el archivo “requirements.txt” y levanté la aplicación con **python app.py**, la cual queda escuchando únicamente en 127.0.0.1:5000. La base de datos es SQLite y se llena con datos ficticios, tal como los usuarios alice, bob y admin, 8 vehículos y 4 pedidos de ejemplo.

<p align="center"><img src="docs/img/image1.png" width="641" alt="Instalación de dependencias y arranque del servidor Flask en el entorno virtual."></p>

*Figura 1. Instalación de dependencias y arranque del servidor Flask en el entorno virtual.*

Al abrir el navegador en http://127.0.0.1:5000 la aplicación carga correctamente. Su interfaz la hice parecida a la de DAuto (tema oscuro, catálogo de vehículos y buscador) para que se entienda mejor el contexto de la organización, aunque es una aplicación independiente.

<p align="center"><img src="docs/img/image2.png" width="481" alt="Página principal de la aplicación de laboratorio funcionando en localhost."></p>

*Figura 2. Página principal de la aplicación de laboratorio funcionando en localhost.*

### Endpoints disponibles

Para verificar que los endpoints existen listé las rutas del archivo “app.py”. Dichas rutas son: la página principal (/), el login (/login), el cierre de sesión (/logout), la búsqueda (/search), el detalle de un vehículo (/vehicle/\<id\>), el envío de reseñas (/vehicle/\<id\>/review), mis pedidos (/my-orders) y el detalle de un pedido (/orders/\<id\>), siendo esta última la que corresponde a mi vulnerabilidad.

<p align="center"><img src="docs/img/image3.png" width="641" alt="Rutas de la aplicación obtenidas con Select-String sobre app.py."></p>

*Figura 3. Rutas de la aplicación obtenidas con Select-String sobre app.py.*

### Configuración de OWASP ZAP

Configuré OWASP ZAP con un Automated Scan sobre http://127.0.0.1:5000 usando el spider tradicional, el cual encontró 15 URLs, entre ellas el login, los 8 vehículos y la búsqueda.

<p align="center"><img src="docs/img/image4.png" width="641" alt="Escaneo automático de ZAP con el spider tradicional sobre la aplicación."></p>

*Figura 4. Escaneo automático de ZAP con el spider tradicional sobre la aplicación.*

Dicho escaneo arrojó 6 alertas, casi todas de cabeceras y configuración, tal como la ausencia de tokens anti-CSRF, la falta de la cabecera Content Security Policy, la falta de la cabecera anti-clickjacking, la filtración de la versión del servidor y la falta de X-Content-Type-Options.

<p align="center"><img src="docs/img/image5.png" width="481" alt="Alertas generadas por ZAP después del escaneo."></p>

*Figura 5. Alertas generadas por ZAP después del escaneo.*

<p align="center"><img src="docs/img/image6.png" width="641" alt="Detalle de la alerta “Cabecera Content Security Policy (CSP) no configurada”."></p>

*Figura 6. Detalle de la alerta “Cabecera Content Security Policy (CSP) no configurada”.*

Cabe mencionar que ZAP no detectó el IDOR por sí solo, debido a que depende de la lógica de la aplicación (quién es dueño de cada pedido) y no de un patrón en las respuestas, por lo que lo probé de forma manual y con el Fuzzer de ZAP en la siguiente fase.

### Repositorio en GitHub

Subimos el proyecto a un repositorio de GitHub con las carpetas “parte-a” y “parte-b”, para que cada quien guarde sus pruebas y mejoras. Cada vulnerabilidad se corrige en su propia rama (“fix-idor”, “fix-sqli” y “fix-xss”) y los cambios entran por pull request, para no pisarnos el archivo “app.py”.

El “.gitignore” excluye el entorno virtual, la base de datos y los logs, y no se sube ninguna credencial real, solo los usuarios ficticios del laboratorio. Chrome incluso me avisó que la contraseña de prueba de alice aparece en filtraciones públicas, lo cual es normal por ser una contraseña tan sencilla, pero sirve para recordar que en una aplicación real las contraseñas débiles también serían un riesgo.

<p align="center"><img src="docs/img/image7.png" width="641" alt="Repositorio del proyecto en GitHub con el commit inicial de la aplicación."></p>

*Figura 7. Repositorio del proyecto en GitHub con el commit inicial de la aplicación.*

<p align="center"><img src="docs/img/image8.png" width="412" alt="Aviso de Chrome sobre la contraseña de prueba de alice (solo de laboratorio)."></p>

*Figura 8. Aviso de Chrome sobre la contraseña de prueba de alice (solo de laboratorio).*

## Parte A: Vulnerabilidades de la aplicación (Actividades 2, 3 y 4)

Las tres vulnerabilidades obligatorias se identificaron con pruebas manuales y con OWASP ZAP, se corrigieron en el código, cada una en su propia rama y su pull request, y se validaron repitiendo las mismas pruebas. Resumen:

| **Vulnerabilidad** | **Endpoint**               | **Corrección**                                           | **Resultado**                                      |
|--------------------|----------------------------|----------------------------------------------------------|----------------------------------------------------|
| SQL Injection      | GET /search                | Consulta parametrizada y escape de comodines             | 6 payloads sin resultados · ZAP: 1 alerta High → 0 |
| XSS almacenado     | Reseñas en /vehicle/\<id\> | Quitar \|safe para volver al escape automático de Jinja  | La respuesta muestra &lt;, &gt; y &amp;            |
| IDOR/BOLA          | GET /orders/\<id\>         | Validar que el pedido sea del usuario de la sesión (403) | Pedidos ajenos: 200 → 403                          |

### SQL Injection en la búsqueda

La vulnerabilidad que me tocó fue SQL Injection, es decir, que una entrada sin validar cambie la consulta que la aplicación manda a la base de datos. La corregí en la rama fix-sqli (pull request \#3) y agregué las evidencias de OWASP ZAP en el pull request \#6.

#### Identificación de la vulnerabilidad

La función search() de app.py armaba la consulta pegando el texto del usuario dentro de la cadena SQL:

<table>
<colgroup>
<col style="width: 100%" />
</colgroup>
<thead>
<tr class="header">
<th><p>q = request.args.get("q", "")</p>
<p>sql = "SELECT id, name, year, price FROM vehicles WHERE name LIKE '%" + q + "%'"</p>
<p>rows = get_db().execute(sql).fetchall()</p></th>
</tr>
</thead>
<tbody>
</tbody>
</table>

| **Concepto**             | **Detalle**                                                                                                                                                                       |
|--------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Componente afectado      | Endpoint GET /search?q= (función search en app.py). No requiere sesión.                                                                                                           |
| Descripción del problema | La entrada se concatena en la consulta. Una comilla cierra la cadena de SQL y lo que sigue se ejecuta como código (OWASP A03:2021, CWE-89).                                       |
| Procedimiento de prueba  | Seis payloads manuales con curl y el navegador (comilla, OR 1=1 y tres UNION SELECT), y un escaneo activo de OWASP ZAP dirigido a /search.                                        |
| Resultado observado      | Con UNION se obtuvieron los 3 usuarios con su rol y hash de contraseña, los 4 pedidos con dirección y monto, y las 5 tablas de la base. ZAP reportó SQL Injection de riesgo High. |
| Riesgo e impacto         | Crítico. Un visitante sin cuenta lee toda la base: puede atacar los hashes sin conexión (incluido el del administrador) y obtiene los datos personales de todos los pedidos.      |

#### Demostración

| **\#** | **Payload en q**                                                           | **Resultado**                                   |
|--------|----------------------------------------------------------------------------|-------------------------------------------------|
| 1      | SUV                                                                        | 1 vehículo (uso normal)                         |
| 2      | '                                                                          | “Error en la consulta”: la comilla rompe el SQL |
| 3      | zzz' OR 1=1--                                                              | Los 8 vehículos, aunque “zzz” no existe         |
| 4      | zzz' UNION SELECT id, username, role, password_hash FROM users--           | 3 usuarios con rol y hash                       |
| 5      | zzz' UNION SELECT id, delivery_address, user_id, total FROM orders--       | 4 pedidos con dirección y monto                 |
| 6      | zzz' UNION SELECT 1, name, 2, type FROM sqlite_master WHERE type='table'-- | Las 5 tablas de la base                         |

<p align="center"><img src="docs/img/image9.png" width="562"></p>

*Figura 9. Payload zzz' OR 1=1--: se listan los 8 vehículos aunque el término no existe.*

<p align="center"><img src="docs/img/image10.png" width="562"></p>

*Figura 10. Payload UNION sobre la tabla users: usuarios, roles y hashes de contraseña en la tabla de resultados.*

<p align="center"><img src="docs/img/image11.png" width="562"></p>

*Figura 11. Payload UNION sobre la tabla orders: direcciones de entrega y montos de todos los clientes.*

En OWASP ZAP 2.17.1 hice un escaneo activo solo con las reglas de SQL Injection, dirigido a /search. Con la intensidad por defecto ZAP no levantó alerta, porque la aplicación oculta el error de SQL detrás de un mensaje genérico. Con la intensidad Insane y el umbral Low, la detectó por comparación booleana: al cambiar el parámetro, los resultados cambian según la condición inyectada.

<p align="center"><img src="docs/img/image12.png" width="519"></p>

*Figura 12. Reporte de ZAP sobre la versión vulnerable: 1 alerta de riesgo alto (SQL Injection).*

<p align="center"><img src="docs/img/image13.png" width="562"></p>

*Figura 13. Detalle de la alerta de ZAP: parámetro q, ataque SUV%, CWE-89, regla 40018.*

#### Implementación de la solución

La corrección usa una consulta parametrizada: el SQL lleva el marcador ? y el texto del usuario viaja aparte como dato, así que SQLite nunca lo interpreta como código. Además escapé los comodines de LIKE y limité la longitud de la búsqueda:

<table>
<colgroup>
<col style="width: 100%" />
</colgroup>
<thead>
<tr class="header">
<th><p>q = request.args.get("q", "")[:100]</p>
<p>patron = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"</p>
<p>sql = "SELECT id, name, year, price FROM vehicles WHERE name LIKE ? ESCAPE '\\'"</p>
<p>rows = get_db().execute(sql, (patron,)).fetchall()</p></th>
</tr>
</thead>
<tbody>
</tbody>
</table>

| **Medida**                     | **Para qué sirve**                                                                |
|--------------------------------|-----------------------------------------------------------------------------------|
| Marcador ? con el valor aparte | Corrección principal. Separa el código de los datos y elimina la inyección.       |
| Escape de % y \_ con ESCAPE    | Los comodines se buscan como texto literal y no permiten listar todo el catálogo. |
| Límite de 100 caracteres       | Defensa en profundidad contra payloads largos.                                    |

El cambio solo toca la función search(), por eso no chocó con las correcciones de XSS e IDOR al unir las ramas en main.

#### Validación de la solución

| **Prueba**                       | **Antes**                      | **Después**                     |
|----------------------------------|--------------------------------|---------------------------------|
| SUV (uso normal)                 | 1 vehículo                     | 1 vehículo (sigue funcionando)  |
| ' (comilla)                      | Error de SQL                   | Sin resultados                  |
| zzz' OR 1=1--                    | 8 vehículos                    | Sin resultados                  |
| UNION sobre users                | 3 usuarios con hash            | Sin resultados                  |
| UNION sobre orders               | 4 pedidos con dirección        | Sin resultados                  |
| UNION sobre sqlite_master        | 5 tablas                       | Sin resultados                  |
| Búsqueda vacía                   | 8 vehículos                    | 8 vehículos (catálogo completo) |
| ZAP, regla SQL Injection (40018) | 1 alerta High en 94 peticiones | 0 alertas en 110 peticiones     |
| test_sqli.py (4 pruebas)         | 6 comprobaciones fallan        | 4/4 OK                          |

<p align="center"><img src="docs/img/image14.png" width="562"></p>

*Figura 14. El mismo payload UNION de la Figura 10 después de la corrección: sin resultados ni fuga de datos.*

<p align="center"><img src="docs/img/image15.png" width="519"></p>

*Figura 15. Reporte de ZAP tras la corrección, con la misma configuración: 0 alertas de riesgo alto.*

El control reduce el riesgo porque la separación entre código y datos la hace el motor de la base de datos. Ya no depende de filtrar palabras o caracteres peligrosos, así que cualquier payload, incluso uno que no probamos, se trata como texto a buscar. La prueba automática test_sqli.py queda en el repositorio para comprobar que la falla no regrese.

#### Registros

La aplicación registra cada búsqueda en app.log. Antes de la corrección, los intentos dejaban también errores de sintaxis SQL, que son un indicador claro de ataque:

<table>
<colgroup>
<col style="width: 100%" />
</colgroup>
<thead>
<tr class="header">
<th><p>INFO SEARCH q="'" ip=127.0.0.1</p>
<p>ERROR SEARCH_ERROR q="'" error=unrecognized token: "'"</p>
<p>INFO SEARCH q="zzz' OR 1=1--" ip=127.0.0.1</p>
<p>INFO SEARCH q="zzz' UNION SELECT id, username, role, password_hash FROM users--" ip=127.0.0.1</p></th>
</tr>
</thead>
<tbody>
</tbody>
</table>

Después de la corrección los intentos se siguen registrando, lo cual sirve para monitorear, pero ya no aparece ningún SEARCH_ERROR, porque la entrada ya no rompe la consulta.

### XSS almacenado en reseñas

En la ficha del vehículo, templates/vehicle.html aplicaba \|safe al comentario recuperado de la base de datos. Eso anulaba el escape de Jinja y permitía que el navegador interpretara la reseña como HTML. Para corregirlo se quitó el filtro y se conservó el texto original en SQLite. Plantilla inicial (https://github.com/CesarEsproncedaP/ciberseguridad-proyecto-final/blob/main/templates/vehicle.html)

#### Tabla antes y después

| **Caso**                         | **Antes · revisión del código**                           | **Después · prueba en Flask**                                        |
|----------------------------------|-----------------------------------------------------------|----------------------------------------------------------------------|
| Reseña existente con \<, \> y &  | El filtro omitía el escape del comentario.                | La respuesta contiene &lt;, &gt; y &amp;.                            |
| Publicación de una reseña normal | El formulario guarda el comentario y redirige a la ficha. | La publicación devolvió 302 y la ficha mostró el texto de la reseña. |

### IDOR/BOLA en pedidos

La vulnerabilidad que me tocó fue el control de acceso roto (IDOR/BOLA), es decir, que un usuario pueda acceder a información de otro usuario porque la aplicación no verifica los permisos sobre el recurso que se pide.

#### Identificación de la vulnerabilidad

Primero revisé el código de la función “order_detail”, la cual consulta el pedido por su id con una consulta parametrizada (por lo que no tiene inyección SQL), pero después de comprobar que el pedido existe no valida que pertenezca al usuario que tiene la sesión iniciada.

<p align="center"><img src="docs/img/image16.png" width="641" alt="Código vulnerable de la función order_detail, sin validación del propietario."></p>

*Figura 16. Código vulnerable de la función order_detail, sin validación del propietario.*

| **Concepto**                 | **Detalle**                                                                                                                                                                |
|------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| **Componente afectado**      | Endpoint **GET /orders/\<id\>** (función order_detail en app.py).                                                                                                          |
| **Descripción del problema** | La aplicación muestra el pedido solicitado sin comprobar que su dueño sea el usuario de la sesión (IDOR/BOLA, OWASP A01:2021 y API1:2023, CWE-639).                        |
| **Procedimiento de prueba**  | Iniciar sesión como alice, abrir /orders/3 (pedido de bob) y recorrer los ids 1 al 6 con curl y con el Fuzzer de ZAP.                                                      |
| **Resultado observado**      | Alice recibió **200** con los datos de bob en los pedidos 3 y 4. Los ids 5 y 6 devolvieron 404 porque no existen.                                                          |
| **Riesgo e impacto**         | **Alto**. Se exponen datos de otros clientes (nombre, vehículo, total, dirección y estatus) y un usuario autenticado puede enumerar todos los pedidos cambiando el número. |

Para la prueba manual inicié sesión como alice, la cual en “Mis pedidos” solo tiene los pedidos 1 y 2. Después escribí directamente en la barra de direcciones /orders/3 y la aplicación me mostró el pedido de bob, con su dirección de entrega y su estatus, lo cual no debería ser posible.

<p align="center"><img src="docs/img/image17.png" width="641" alt="Mis pedidos de alice: solo aparecen los pedidos 1 y 2."></p>

*Figura 17. Mis pedidos de alice: solo aparecen los pedidos 1 y 2.*

<p align="center"><img src="docs/img/image18.png" width="641" alt="Alice abre /orders/3 y ve el pedido que pertenece a bob."></p>

*Figura 18. Alice abre /orders/3 y ve el pedido que pertenece a bob.*

Para comprobar el alcance usé curl con la cookie de sesión de alice y recorrí los ids del 1 al 6. El resultado fue 200 en los pedidos del 1 al 4 (incluyendo los de bob) y 404 en el 5 y el 6, tal como se ve en la captura (la cookie está tapada).

<p align="center"><img src="docs/img/image19.png" width="641" alt="Recorrido de los pedidos 1 al 6 con la sesión de alice antes de la corrección."></p>

*Figura 19. Recorrido de los pedidos 1 al 6 con la sesión de alice antes de la corrección.*

Al igual repetí la prueba con el Fuzzer de OWASP ZAP, seleccionando el id del pedido y usando un payload numérico del 1 al 6, con el mismo resultado.

<p align="center"><img src="docs/img/image20.png" width="572" alt="Ubicación de fuzz sobre el id del pedido en la petición GET /orders/3."></p>

*Figura 20. Ubicación de fuzz sobre el id del pedido en la petición GET /orders/3.*

<p align="center"><img src="docs/img/image21.png" width="641" alt="Resultados del Fuzzer antes de la corrección: 200 para los ids 1 al 4 y 404 para el 5 y el 6."></p>

*Figura 21. Resultados del Fuzzer antes de la corrección: 200 para los ids 1 al 4 y 404 para el 5 y el 6.*

#### Implementación de la solución

Corregí la vulnerabilidad en la rama “fix-idor”. La solución consiste en comparar el dueño del pedido con el usuario de la sesión y, si no coincide, responder 403, dejando como excepción al rol admin. El cambio fue el siguiente:

> if order is None:
>
> abort(404)
>
> if order\["user_id"\] != session\["user_id"\] and session.get("role") != "admin":
>
> abort(403)

<p align="center"><img src="docs/img/image22.png" width="641" alt="Diferencia (git diff) de la corrección: se reemplaza el comentario vulnerable por la validación de autorización."></p>

*Figura 22. Diferencia (git diff) de la corrección: se reemplaza el comentario vulnerable por la validación de autorización.*

Hice el commit “Fix IDOR: validar propietario del pedido” y abrí el pull request \#1 hacia main, el cual ya se unió a main una vez que estuvieron también las ramas de mis compañeros.

<p align="center"><img src="docs/img/image23.png" width="641" alt="Pull request #1 de la rama fix-idor hacia main (ya unido a main)."></p>

*Figura 23. Pull request \#1 de la rama fix-idor hacia main, tal como estaba al abrirlo (ya se unió a main).*

#### Validación de la solución

Reinicié la aplicación, volví a iniciar sesión con alice y repetí las mismas pruebas de antes. Los resultados fueron los siguientes:

| **Prueba**                     | **Antes de la corrección**   | **Después de la corrección**             |
|--------------------------------|------------------------------|------------------------------------------|
| **Pedidos 1 y 2 (de alice)**   | 200                          | 200 (sigue funcionando)                  |
| **Pedidos 3 y 4 (de bob)**     | 200 (se ven datos de bob)    | **403** Acceso denegado                  |
| **Pedidos 5 y 6 (no existen)** | 404                          | 404                                      |
| **Fuzzer de ZAP**              | 200 en 1 al 4 y 404 en 5 y 6 | 200 en 1 y 2, 403 en 3 y 4, 404 en 5 y 6 |

<p align="center"><img src="docs/img/image24.png" width="641" alt="Recorrido de los pedidos 1 al 6 con la sesión de alice después de la corrección."></p>

*Figura 24. Recorrido de los pedidos 1 al 6 con la sesión de alice después de la corrección.*

<p align="center"><img src="docs/img/image25.png" width="641" alt="Al abrir /orders/3 con alice ahora la aplicación responde Error 403."></p>

*Figura 25. Al abrir /orders/3 con alice ahora la aplicación responde Error 403.*

<p align="center"><img src="docs/img/image26.png" width="641" alt="Resultados del Fuzzer después de la corrección: 403 en los pedidos 3 y 4."></p>

*Figura 26. Resultados del Fuzzer después de la corrección: 403 en los pedidos 3 y 4.*

El control reduce el riesgo debido a que la autorización se comprueba del lado del servidor en cada petición, por lo que ya no depende de que el número del pedido sea difícil de adivinar ni de lo que muestre la interfaz. Aunque un usuario cambie el id en la URL, la aplicación decide con base en la sesión si le corresponde ver ese recurso.

## Análisis de registros (Actividad 5)

### Cronología de la aplicación

| **Hora UTC** | **Origen ficticio** | **Evento**                     | **HTTP** |
|--------------|---------------------|--------------------------------|----------|
| 19:20:19.435 | 192.0.2.10          | AUTH_REQUIRED                  | 401      |
| 19:20:19.527 | 192.0.2.10          | LOGIN_OK                       | 302      |
| 19:20:19.532 | 192.0.2.20          | ACCESS_DENIED                  | 403      |
| 19:20:19.630 | 192.0.2.30          | Primer LOGIN_FAIL              | 401      |
| 19:20:19.988 | 192.0.2.30          | LOGIN_RATE_LIMITED             | 429      |
| 19:20:20.115 | 192.0.2.30          | SECURITY_ALERT · siete eventos | —        |

El origen 192.0.2.30 produjo seis rechazos por credenciales inválidas y un rechazo por el límite de solicitudes. La sexta respuesta 401 corresponde a la comprobación de que el límite se restablece al vencer la ventana. Los eventos 401 y 403 de otros orígenes quedaron fuera de esa alerta.

### Evidencia del detector

{

"event": "SECURITY_ALERT",

"timestamp": "2026-11-26T19:20:20.115933+00:00",

"source_ip": "192.0.2.30",

"count": 7,

"window_minutes": 10

}

*Figura 27. Salida real del detector en el entorno de prueba de Flask. Las direcciones IP pertenecen a un rango reservado para documentación.*

### Registro del host Windows

En el equipo Windows se activó la auditoría de errores y probó la detección (ver la sección “Capa del equipo Windows”, Figuras 33 a 37). El evento 4625 representa un inicio de sesión fallido. El evento 4656 registra una solicitud de acceso a un objeto y, como la auditoría se configuró solo para errores, en las pruebas apareció como “Error de auditoría” de la categoría File System, es decir, como un acceso denegado. De los 6 eventos 4656, 4 son de vendedor1 sobre C:\DAutoLab\datos y 2 son ruido de eventvwr.msc. El script deteccion.ps1 (rama mejora-host, carpeta parte-b/mejora-host) consultó ambos identificadores en el registro Security de los últimos diez minutos, contó 10 eventos (6 del 4656 y 4 del 4625), superó el umbral de tres y guardó la alerta en alertas.log.

### Correlación y hallazgos

Para cruzar las fuentes se toma el tiempo de Windows y se convierte a UTC. Luego se comparan la IP cuando exista, la cuenta, el tipo de acción y el recurso. El horario de una alerta identifica la ventana de análisis. Si solo coincide la hora, el resultado se reporta como coincidencia temporal.

La corrida de Flask confirma la visibilidad de los rechazos y el funcionamiento de su alerta, y la corrida de Windows confirma lo mismo en el equipo. Sin embargo, las dos pruebas se hicieron en momentos distintos: los eventos de Windows se generaron entre las 12:25 y las 12:44 de la hora local (UTC−6), es decir, entre las 18:25 y las 18:44 UTC, y la alerta de Flask se emitió a las 19:20 UTC. Por eso no hay una ventana común y solo se puede comparar el tipo de evento, no construir una secuencia única. Para un incidente real, la cronología conjunta exige convertir la hora de Windows a UTC y cruzarla con la de Flask.

### Registros del control de acceso (IDOR)

Para la Actividad 5 generé eventos controlados con las mismas pruebas: accesos permitidos y accesos a pedidos ajenos. La aplicación guarda sus registros en el archivo “app.log”, en donde los accesos permitidos quedan como **ORDER_VIEW** y los bloqueados como **ACCESS_DENIED** con el usuario y la ruta.

<p align="center"><img src="docs/img/image27.png" width="641" alt="Registro app.log con eventos ORDER_VIEW y ACCESS_DENIED de alice."></p>

*Figura 28. Registro app.log con eventos ORDER_VIEW y ACCESS_DENIED de alice.*

Estos registros apoyan la detección y el análisis de incidentes porque permiten ver quién intentó acceder a qué recurso y cuándo. Por ejemplo, varios ACCESS_DENIED seguidos del mismo usuario sobre pedidos con números consecutivos (3, 4, 5…) es una señal clara de que alguien está enumerando pedidos, por lo que se podría generar una alerta o bloquear la cuenta.

## Parte B: Mejora de monitoreo y detección (Actividad 7)

El equipo eligió la Opción B (monitoreo y detección) y la implementó en dos capas: la aplicación Flask, donde se registran y limitan los intentos contra el portal, y el equipo Windows, donde se auditan los accesos a los datos y respaldos de DAuto. La evaluación de la mejora completa está en la Actividad 8.

### Capa de aplicación

Flask genera security-events.jsonl con tiempo UTC, tipo de evento, estado HTTP, identificador de solicitud, ID de usuario cuando hay sesión, origen, método y patrón de ruta. El registro nuevo excluye contraseñas, cookies, cuerpos de solicitud y nombres de usuario ingresados. El sistema conserva el registro previo app.log.

#### Controles y validación

| **Control**                | **Resultado observado**                                                                                                                                                                                             |
|----------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Acceso sin sesión          | HTTP 401 con enlace al inicio de sesión y regreso a la vista de pedidos tras autenticar.                                                                                                                            |
| Acceso denegado            | HTTP 403 y ACCESS_DENIED en una ruta de prueba que activa el manejador.                                                                                                                                             |
| Límite de inicio de sesión | Cinco solicitudes con credenciales inválidas devolvieron 401. La sexta devolvió 429 y Retry-After. Luego de expirar la ventana en la base de prueba, se admitió otra solicitud y devolvió 401 por las credenciales. |
| Alerta                     | alerta.py detectó siete eventos del origen ficticio 192.0.2.30. El umbral configurado fue de tres eventos por origen en diez minutos.                                                                               |

### Capa del equipo Windows

#### Solución implementada

La solución tiene 3 partes. La primera fue activar la auditoría de Windows para los errores. Debido a que mi Windows está en español, usé los identificadores (GUID) de las subcategorías en lugar de sus nombres: Sistema de archivos, Inicio de sesión y Manipulación de identificadores.

> auditpol /set /subcategory:"{0CCE921D-69AE-11D9-BED3-505054503030}" /failure:enable
>
> auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /failure:enable
>
> auditpol /set /subcategory:"{0CCE9223-69AE-11D9-BED3-505054503030}" /failure:enable

La segunda fue agregar una regla de auditoría (SACL) de errores con control total para todos los usuarios sobre las carpetas “datos” y “respaldos”. Al principio usé el nombre “Everyone” y Windows me marcó el error IdentityNotMappedException, debido a que en español el grupo se llama “Todos”, por lo que lo resolví usando su identificador universal (SID S-1-1-0).

> \$sid = New-Object System.Security.Principal.SecurityIdentifier("S-1-1-0")
>
> \$r = New-Object System.Security.AccessControl.FileSystemAuditRule(\$sid,"FullControl","ContainerInherit,ObjectInherit","None","Failure")
>
> \$acl = Get-Acl C:\DAutoLab\datos; \$acl.AddAuditRule(\$r); Set-Acl C:\DAutoLab\datos \$acl

<p align="center"><img src="docs/img/image28.png" width="641" alt="Regla de auditoría de errores sobre la carpeta datos y configuración de auditpol para el sistema de archivos."></p>

*Figura 29. Regla de auditoría de errores sobre la carpeta datos y configuración de auditpol para el sistema de archivos.*

La tercera fue un script de detección en PowerShell (“deteccion.ps1”), el cual cuenta los eventos **4625** (inicio de sesión fallido) y **4656** (acceso denegado a un objeto) de los últimos 10 minutos y, si hay 3 o más, muestra una alerta en rojo y la guarda en “alertas.log”:

> \$desde = (Get-Date).AddMinutes(-10)
>
> \$ev = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625,4656; StartTime=\$desde} -ErrorAction SilentlyContinue
>
> \$n = (\$ev \| Measure-Object).Count
>
> "\[{0}\] Eventos en los ultimos 10 min: {1}" -f (Get-Date), \$n
>
> if (\$n -ge 3) {
>
> \$msg = "\[{0}\] ALERTA: {1} eventos de acceso fallido" -f (Get-Date), \$n
>
> Write-Host \$msg -ForegroundColor Red
>
> Add-Content C:\DAutoLab\alertas.log \$msg
>
> }

<p align="center"><img src="docs/img/image29.png" width="641" alt="Script deteccion.ps1 subido al repositorio, en la rama mejora-host (carpeta parte-b/mejora-host)."></p>

*Figura 30. Script deteccion.ps1 subido al repositorio, en la rama mejora-host (carpeta parte-b/mejora-host).*

#### Pruebas realizadas

Generé eventos controlados con dos pruebas. En la primera abrí una sesión como vendedor1 con runas e intenté listar la carpeta de datos, a lo que Windows respondió “Acceso denegado a la ruta”.

<p align="center"><img src="docs/img/image30.png" width="641" alt="Sesión de vendedor1 intentando listar C:\DAutoLab\datos y recibiendo acceso denegado."></p>

*Figura 31. Sesión de vendedor1 intentando listar C:\DAutoLab\datos y recibiendo acceso denegado.*

En la segunda intenté abrir una sesión como ti_dauto escribiendo la contraseña mal varias veces a propósito, y también equivoqué la de vendedor1 en un intento, por lo que Windows respondió el error 1326 (nombre de usuario o contraseña incorrectos).

<p align="center"><img src="docs/img/image31.png" width="641" alt="Intentos fallidos de inicio de sesión de ti_dauto con contraseña incorrecta (error 1326)."></p>

*Figura 32. Intentos fallidos de inicio de sesión de ti_dauto con contraseña incorrecta (error 1326).*

#### Resultados obtenidos

En el Visor de eventos (Registros de Windows, Seguridad) filtré primero por el ID 4656, y aparecieron 6 eventos de “Error de auditoría” de la categoría File System:

<p align="center"><img src="docs/img/image32.png" width="641" alt="Visor de eventos filtrado por el ID 4656: 6 eventos de error de auditoría."></p>

*Figura 33. Visor de eventos filtrado por el ID 4656: 6 eventos de error de auditoría.*

Para ver quién y qué objeto intervino, consulté los datos de los eventos con PowerShell. Cuatro eventos son de vendedor1 sobre C:\DAutoLab\datos, que son los intentos que hice. Los otros dos son de mi usuario sobre “eventvwr.msc”, que se generaron solo por abrir el Visor de eventos, por lo que son ruido normal y no un ataque.

<p align="center"><img src="docs/img/image33.png" width="481" alt="Eventos 4656: usuario y objeto de cada acceso denegado."></p>

*Figura 34. Eventos 4656: usuario y objeto de cada acceso denegado.*

Después filtré por el ID 4625 y aparecieron los inicios de sesión fallidos (12 en total en el registro, de los cuales los más recientes son los de esta prueba):

<p align="center"><img src="docs/img/image34.png" width="641" alt="Visor de eventos filtrado por el ID 4625: inicios de sesión fallidos."></p>

*Figura 35. Visor de eventos filtrado por el ID 4625: inicios de sesión fallidos.*

<p align="center"><img src="docs/img/image35.png" width="343" alt="Eventos 4625: cuenta para la que falló el inicio de sesión (ti_dauto y vendedor1)."></p>

*Figura 36. Eventos 4625: cuenta para la que falló el inicio de sesión (ti_dauto y vendedor1).*

Por último ejecuté el script de detección. En los últimos 10 minutos contó **10 eventos** (6 del 4656 y 4 del 4625), por lo que superó el umbral de 3, mostró la alerta en rojo y la escribió en “alertas.log”.

<p align="center"><img src="docs/img/image36.png" width="641" alt="Ejecución de deteccion.ps1: alerta de 10 eventos de acceso fallido y contenido de alertas.log."></p>

*Figura 37. Ejecución de deteccion.ps1: alerta de 10 eventos de acceso fallido y contenido de alertas.log.*

Con esto quedó comprobado que ahora los accesos denegados y los inicios de sesión fallidos dejan evidencia, que se pueden analizar en el Visor de eventos y que un script sencillo puede convertirlos en una alerta. También cabe mencionar que Windows 11 Home sí permitió esta configuración, pero los eventos 4656 empezaron a aparecer hasta que activé además la subcategoría “Manipulación de identificadores”, por lo que conviene dejarla habilitada.

## Actividad 8: Evaluación de resultados

Para la Parte B el equipo eligió la Opción B (monitoreo y detección), con dos capas: una en la aplicación Flask y otra en el equipo Windows donde viven los datos y respaldos de DAuto. En esta sección se evalúa la mejora completa con los resultados de ambas.

### Riesgo que motivó la mejora

En el escenario de ransomware, antes de cifrar o borrar la información el atacante hace intentos previos: prueba contraseñas en el portal o en el equipo y trata de entrar a las carpetas de datos y respaldos. En la aplicación pasa lo mismo con la fuerza bruta en el login o con la enumeración de pedidos. Si nadie registra ni revisa esos intentos, el incidente se descubre cuando ya hay daño.

### Situación inicial

| **Capa**           | **Antes de la mejora**                                                                                                                                                                               |
|--------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Aplicación (Flask) | Solo existía app.log en texto libre. El login aceptaba intentos ilimitados, no había una respuesta 401 distinta para falta de autenticación y ningún mecanismo convertía los rechazos en una alerta. |
| Equipo (Windows)   | Los permisos de icacls bloqueaban el acceso (por ejemplo, vendedor1 en datos), pero el bloqueo no dejaba rastro: no se auditaban los accesos denegados ni los inicios de sesión fallidos.            |

### Solución implementada

| **Capa**   | **Qué se implementó**                                                                                                                                                                                                                                                                                                                               |
|------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Aplicación | Registro estructurado security-events.jsonl (hora UTC, evento, estado HTTP, request_id, usuario, IP, método y ruta, sin contraseñas ni cookies). Respuestas 401 y 403 diferenciadas. Límite de 5 intentos de login por IP en 60 segundos, con 429 y Retry-After. Script alerta.py que agrupa eventos por origen y alerta con 3 o más en 10 minutos. |
| Equipo     | Auditoría de errores con auditpol (Sistema de archivos, Inicio de sesión y Manipulación de identificadores). Regla de auditoría (SACL) de errores sobre las carpetas datos y respaldos para el SID S-1-1-0. Script deteccion.ps1 que cuenta los eventos 4625 y 4656 de los últimos 10 minutos y alerta con 3 o más en alertas.log.                  |

### Pruebas realizadas

- **Aplicación:** acceso sin sesión a /my-orders, acceso a una ruta prohibida, seis inicios de sesión con credenciales inválidas desde el origen ficticio 192.0.2.30 y ejecución de alerta.py. Las cuatro pruebas de regresión pasaron.

- **Equipo:** sesión de vendedor1 con runas intentando listar C:\DAutoLab\datos, varios inicios de sesión de ti_dauto y uno de vendedor1 con contraseña incorrecta (error 1326), revisión en el Visor de eventos y ejecución de deteccion.ps1.

### Resultados obtenidos

| **Prueba**                 | **Resultado**                                                                              |
|----------------------------|--------------------------------------------------------------------------------------------|
| Acceso sin sesión          | HTTP 401 y evento AUTH_REQUIRED                                                            |
| Acceso denegado            | HTTP 403 y evento ACCESS_DENIED                                                            |
| Fuerza bruta en el login   | Cinco respuestas 401. La sexta devolvió 429 con Retry-After (LOGIN_RATE_LIMITED)           |
| Alerta de la aplicación    | alerta.py: SECURITY_ALERT con 7 eventos del origen 192.0.2.30 en 10 minutos                |
| Acceso denegado a datos    | 6 eventos 4656: 4 de vendedor1 sobre C:\DAutoLab\datos y 2 de ruido (eventvwr.msc)         |
| Inicios de sesión fallidos | Eventos 4625 de ti_dauto y vendedor1 (12 en el registro, 4 dentro de la ventana de prueba) |
| Alerta del equipo          | deteccion.ps1: “ALERTA: 10 eventos de acceso fallido”, guardada en alertas.log             |

<table>
<colgroup>
<col style="width: 100%" />
</colgroup>
<thead>
<tr class="header">
<th><p>{"event": "SECURITY_ALERT", "timestamp": "2026-11-26T19:20:20.115933+00:00",</p>
<p>"source_ip": "192.0.2.30", "count": 7, "window_minutes": 10}</p></th>
</tr>
</thead>
<tbody>
</tbody>
</table>

*Salida del detector de la aplicación. Las IP pertenecen a un rango reservado para documentación.*

Las evidencias de Windows se muestran en la sección de la mejora del equipo: los eventos 4656 con usuario y objeto en la Figura 34 y la ejecución de deteccion.ps1 con la alerta de 10 eventos en la Figura 37.

La mejora es un avance verificable respecto del avance: los mismos bloqueos que antes eran silenciosos ahora dejan evidencia con usuario, objeto, hora y origen, y se convierten en una alerta en las dos capas. Además, la aplicación ya no solo detecta la fuerza bruta: la frena con el límite de intentos.

### Limitaciones y riesgos pendientes

- Los dos detectores se ejecutan a mano. Si nadie los corre, no hay alerta. Lo recomendable es programarlos (Programador de tareas o cron).

- Las alertas se quedan en archivos locales y en pantalla, no llegan por correo ni a un SIEM. Un atacante con permisos de administrador podría borrar los registros.

- Las dos capas no se correlacionan solas. Hay que convertir la hora de Windows a UTC y comparar cuenta, IP y recurso a mano.

- Los umbrales (3 eventos en 10 minutos) son fijos y generan falsos positivos, como los dos eventos de eventvwr.msc. El script del equipo no distingue entre usuarios.

- El límite de login es por IP: varios usuarios detrás de la misma IP se afectan entre sí, y un atacante con muchas IP lo evita.

- Los intentos de SQL Injection quedan en app.log, pero no en security-events.jsonl, así que alerta.py no los cuenta.

- La auditoría del equipo solo cubre datos y respaldos. El bucket de S3 no tiene monitoreo (CloudTrail no se configuró).

## Actividad 9: Respuesta a incidentes

### Escenario

El procedimiento cubre un intento de ransomware contra DAuto: un atacante obtiene o adivina la contraseña de una cuenta, intenta llegar a la base de datos y a los respaldos para cifrarlos, y en el camino deja intentos fallidos en el portal y en el equipo. Sigue las etapas de NIST SP 800-61 (detección, análisis, contención, recuperación y verificación), y en cada acción indico si se probó en el laboratorio o si es una recomendación.

### Roles

| **Rol**                       | **Responsabilidad en el incidente**                                                                                   |
|-------------------------------|-----------------------------------------------------------------------------------------------------------------------|
| TI (ti_dauto)                 | Responde: revisa alertas, contiene, restaura y verifica. Es el único perfil con acceso a datos y respaldos.           |
| Gerente                       | Decide paros del servicio, autoriza la restauración y comunica a la dirección y, si aplica, a los clientes afectados. |
| Desarrollo (equipo de la app) | Revisa security-events.jsonl y app.log, y corrige la aplicación si la entrada fue por ahí.                            |

### Procedimiento por etapas

| **Etapa**           | **Acciones**                                                                                                                                                                                                                                                                                                              | **Estado**                                                                                                                               |
|---------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------|
| **1. Detección**    | Ejecutar deteccion.ps1 y alerta.py. Disparadores: 3 o más eventos 4625/4656 en 10 minutos, un SECURITY_ALERT de la aplicación, varios 429 seguidos o archivos de datos con una extensión desconocida o una nota de rescate.                                                                                               | Probado (las dos alertas se dispararon). Programar los scripts y avisar por correo: recomendado.                                         |
| **2. Análisis**     | En el Visor de eventos, filtrar 4625 y 4656 y obtener cuenta, objeto y hora con Get-WinEvent. En security-events.jsonl, buscar el origen, las rutas y el request_id. Pasar las horas a UTC y cruzar ambas fuentes. Confirmar si se tocaron datos o respaldos y descartar ruido (por ejemplo, eventvwr.msc).               | Probado (consultas de César y cronología de Diego). Correlación automática en un SIEM: recomendado.                                      |
| **3. Contención**   | Deshabilitar la cuenta sospechosa (net user \<cuenta\> /active:no), desconectar el equipo de la red, detener el contenedor (docker compose stop) y preservar evidencia (wevtutil epl Security, copia de app.log y security-events.jsonl). En la app, el límite de intentos ya frena la fuerza bruta. No pagar el rescate. | Probado: límite de login (429), 403 en pedidos ajenos y docker compose stop. Deshabilitar la cuenta y exportar el registro: recomendado. |
| **4. Recuperación** | Eliminar la causa (cuenta comprometida o vulnerabilidad), cambiar contraseñas, descargar de S3 el último respaldo sano, descifrarlo con 7-Zip, restaurar dauto.db y levantar el contenedor.                                                                                                                               | Probado: descarga, descifrado y restauración. Cambio de contraseñas y MFA: recomendado.                                                  |
| **5. Verificación** | Comparar el SHA256 del archivo restaurado con el de referencia, repetir las pruebas de la aplicación (test_sqli.py, pruebas de regresión de la aplicación, fuzzer de IDOR) y volver a correr los detectores para confirmar que no hay actividad. Vigilar 48 horas y documentar las lecciones aprendidas.                                       | Probado: hash (True) y pruebas de regresión. Vigilancia de 48 horas e informe de lecciones: recomendado.                                 |

### Relación con el escenario de ransomware: probado contra recomendado

| **Probado en el laboratorio**                                  | **Recomendado, no implementado**                                                      |
|----------------------------------------------------------------|---------------------------------------------------------------------------------------|
| Auditoría de accesos denegados y logins fallidos (4656 y 4625) | Programar deteccion.ps1 y alerta.py, y enviar las alertas por correo                  |
| Alertas en la aplicación y en el equipo                        | Centralizar los registros en un SIEM (Wazuh o ELK) y configurar CloudTrail para S3    |
| Límite de intentos de login con 429                            | MFA para TI y para el acceso a AWS                                                    |
| Correcciones de SQLi, XSS e IDOR, con pruebas de regresión     | Object Lock y SSE-KMS en el bucket de respaldos                                       |
| Respaldo cifrado en S3 con versionado y retención de 90 días   | Respaldo diario automático                                                            |
| Restauración con comprobación de hash                          | Exportar el registro de seguridad y deshabilitar cuentas como parte del procedimiento |
| Permisos mínimos por perfil                                    | Simulacro completo del procedimiento y plan de comunicación a clientes                |

La parte más fuerte del procedimiento es la recuperación: el respaldo está fuera del equipo, cifrado y versionado, y la restauración ya se comprobó. La más débil es la detección, porque depende de que alguien ejecute los scripts. Si el ransomware actúa fuera de horario, nadie se entera a tiempo. Por eso la primera recomendación es automatizar las alertas.

## Relación con marcos de referencia

La siguiente tabla relaciona los controles de todo el proyecto con OWASP, ISO/IEC 27001:2022 (Anexo A), NIST CSF 2.0 y MITRE ATT&CK.

| **Control del proyecto**                     | **OWASP / CWE**                         | **ISO/IEC 27001:2022**             | **NIST CSF 2.0**              | **MITRE ATT&CK** |
|----------------------------------------------|-----------------------------------------|------------------------------------|-------------------------------|------------------|
| Consultas parametrizadas (SQLi)              | A03:2021 Inyección · CWE-89             | A.8.28 Codificación segura         | PR.PS-06                      | T1190            |
| Escape de contenido (XSS)                    | A03:2021 Inyección · CWE-79             | A.8.28 Codificación segura         | PR.PS-06                      | —                |
| Validación del propietario (IDOR)            | A01:2021 · API1:2023 · CWE-639          | A.5.15 y A.8.3                     | PR.AA-05                      | —                |
| Límite de login, 401 y 403                   | A07:2021 Fallas de autenticación        | A.8.5 Autenticación segura         | PR.AA-03                      | T1110            |
| Registro y alertas (app y Windows)           | A09:2021 Fallas de registro y monitoreo | A.8.15 Registro y A.8.16 Monitoreo | DE.CM y DE.AE                 | T1110 y T1083    |
| Pruebas con ZAP y regresión                  | OWASP Testing Guide                     | A.8.29 Pruebas de seguridad        | ID.RA-01                      | —                |
| Permisos mínimos por perfil (avance)         | —                                       | A.5.15, A.5.18 y A.8.3             | PR.AA-05                      | —                |
| Cifrado y respaldo con restauración (avance) | —                                       | A.8.24 y A.8.13                    | PR.DS-01, PR.DS-11 y RC.RP-03 | Mitiga T1486     |
| Procedimiento de respuesta a incidentes      | —                                       | A.5.24 a A.5.28                    | RS.MA, RS.AN, RS.MI y RC.RP   | —                |

*T1190: explotación de una aplicación expuesta. T1110: fuerza bruta. T1083: descubrimiento de archivos y directorios. T1486: datos cifrados para causar impacto, que es la técnica característica del ransomware.*

## Conclusiones

En el avance el equipo protegió la infraestructura y los datos de DAuto con permisos mínimos, cifrado y respaldos probados. En esta etapa comprobamos que esos controles no bastan si la aplicación web es vulnerable. Con la inyección SQL, un visitante sin cuenta obtenía los hashes de todos los usuarios y los datos de todos los pedidos, sin tocar las carpetas protegidas. Las tres vulnerabilidades de la Parte A se corrigieron en el código y se validaron con las mismas pruebas que las demostraron. En el caso de la inyección SQL, ZAP pasó de una alerta High a cero y las pruebas automáticas pasan 4/4.

La mejora de monitoreo cambió lo más importante para el escenario de ransomware: los intentos previos ya no son silenciosos. Tanto la aplicación como el equipo Windows registran los rechazos y generan una alerta, y la aplicación además frena la fuerza bruta. La recuperación ya estaba probada desde el avance, así que el procedimiento de respuesta tiene una base real en sus cinco etapas.

Lo que queda pendiente es automatizar y centralizar: programar los detectores, mandar las alertas a donde alguien las vea, activar MFA para TI y proteger los respaldos con Object Lock. Con eso DAuto pasaría de detectar un ataque si alguien revisa a detectarlo a tiempo.

Una lección del proyecto es que las herramientas automáticas no sustituyen a las pruebas manuales. ZAP no encontró el IDOR, porque depende de la lógica de quién es dueño de cada pedido. Con la configuración por defecto tampoco encontró la inyección SQL, porque la aplicación ocultaba el error. Las dos se confirmaron a mano.
