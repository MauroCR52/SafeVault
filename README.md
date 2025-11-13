# Proyecto de Seguridad SafeVault

Este proyecto implementa una API web segura en ASP.NET Core, enfocándose en la prevención de vulnerabilidades comunes y la implementación de control de acceso.

## Resumen de Vulnerabilidades y Arreglos

### 1. Inyección SQL (SQL Injection)

* **Vulnerabilidad Identificada (Act. 1 y 3):** El código original podría haber construido consultas SQL concatenando directamente la entrada del usuario, permitiendo a un atacante alterar la consulta.
* **Arreglo Aplicado:** Se implementaron **consultas parametrizadas** usando Dapper en `ApiController.cs`.
    * *Código Seguro (Solución):* `var sql = "INSERT INTO ... VALUES (@Username, @Email, ...)";`
    * Al usar `@Username`, la base de datos trata la entrada del usuario como un valor literal, no como un comando ejecutable, neutralizando el ataque.



### 2. Cross-Site Scripting (XSS)

* **Vulnerabilidad Identificada (Act. 1 y 3):** La aplicación almacenaba y (potencialmente) mostraba entradas del usuario sin "limpiarlas". Un atacante podría inyectar etiquetas `<script>...</script>` que se ejecutarían en el navegador de otra víctima.
* **Arreglo Aplicado:** Se utilizó la librería `HtmlSanitizer` (inyectada como servicio) en el endpoint `/submit` de `ApiController.cs`.
    * *Código Seguro (Solución):* `var sanitizedUsername = _sanitizer.Sanitize(username);`
    * Esto remueve todas las etiquetas HTML peligrosas (como `<script>`, `onerror`, etc.) antes de almacenar los datos.



### 3. Autenticación y Autorización (Act. 2)

* **Vulnerabilidad (Autenticación):** Las contraseñas no debían guardarse en texto plano.
    * **Arreglo:** Se usó `BCrypt.Net-Next` en `AuthController.cs` para aplicar un **hash** seguro a las contraseñas (`BCrypt.HashPassword`) antes de guardarlas. El login verifica la contraseña usando `BCrypt.Verify`.
* **Vulnerabilidad (Autorización):** Funcionalidad crítica (como `/admin`) estaba expuesta.
    * **Arreglo:** Se implementó **Role-Based Access Control (RBAC)**.
        1.  El `TokenService.cs` genera un **Token JWT** que incluye el `Role` del usuario.
        2.  `Program.cs` configura el middleware de `AddAuthentication` y `AddAuthorization`.
        3.  El endpoint `/admin` en `ApiController.cs` está protegido con el atributo `[Authorize(Roles = "Admin")]`.



## Cómo Asistió Microsoft Copilot

Copilot fue fundamental en las 3 actividades para cumplir los 5 puntos de su uso:

1.  **Generación de Código Seguro (Act. 1):** Al solicitar a Copilot que generara el código para insertar datos con Dapper, automáticamente sugirió el uso de consultas parametrizadas, cumpliendo el requisito de prevención de SQLi.
2.  **Implementación de Seguridad (Act. 2):** Se le pidió a Copilot "generar un endpoint de login con JWT y BCrypt". Copilot generó la lógica completa para hashear, verificar y crear los tokens JWT (que luego se refactorizó en `TokenService.cs`). También ayudó a implementar el atributo `[Authorize]` y la configuración en `Program.cs`.
3.  **Depuración y Pruebas (Act. 3 y Pruebas):** Se usó Copilot para generar los *exploits* (payloads de ataque) en el proyecto `SafeVault.Tests`. Al pedir "generar un test NUnit para XSS", Copilot sugirió inyectar un string con `<script>` y luego verificar que dicho string fuera limpiado, validando la solución de `HtmlSanitizer`.