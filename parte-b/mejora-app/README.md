# Mejora de seguridad de la aplicación DAuto

Flask conserva `app.log` y escribe los eventos de seguridad en `security-events.jsonl`.
La aplicación no toma la IP de encabezados reenviados. En el laboratorio se usa la IP
que Flask obtiene de la conexión. No aplicar este límite por IP compartida como único
control de autenticación en producción.

El límite admite cinco envíos del formulario de inicio de sesión por IP en una ventana de
60 segundos iniciada con el primer envío. Abarca envíos con credenciales válidas e inválidas.
Los intentos de esa IP se cuentan en SQLite y no se reinician por un inicio de sesión exitoso.
La respuesta 429 incluye los segundos restantes de la ventana en `Retry-After`.

Ejecutar desde el directorio del proyecto después de generar eventos:

```powershell
python parte-b/mejora-app/alerta.py
```

Opciones: `--log`, `--window-minutes` (10) y `--threshold` (3).
El script agrupa los eventos por origen. Termina con código 0 sin alertas, 1 cuando emite una
alerta y 2 si no puede leer el registro o los argumentos no son válidos.
