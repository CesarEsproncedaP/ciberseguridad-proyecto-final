# Evidencias de IDOR/BOLA

Capturas de la identificación (antes) y la validación (después) de la corrección en `GET /orders/<id>`.
La cookie de sesión está tapada en las capturas de curl. Detalle completo en el informe técnico.

| Archivo | Qué muestra |
|---|---|
| 01 | Código vulnerable de `order_detail`, sin validar el propietario |
| 02 | Mis pedidos de alice (solo 1 y 2) |
| 03 | Alice abre `/orders/3` y ve el pedido de bob |
| 04 | curl, ids 1 a 6 con la sesión de alice, antes: 200 en 1 a 4 |
| 05 y 06 | Fuzzer de ZAP antes de la corrección |
| 07 | `git diff` de la corrección |
| 08 | curl después: 403 en los pedidos ajenos |
| 09 | Error 403 en el navegador |
| 10 | Fuzzer de ZAP después de la corrección |
| 11 | `app.log` con `ORDER_VIEW` y `ACCESS_DENIED` |
