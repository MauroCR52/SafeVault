using NUnit.Framework;
using Microsoft.AspNetCore.Mvc.Testing;
using System.Net.Http;
using System.Threading.Tasks;
using System.Collections.Generic;
using System.Net;
using System.Net.Http.Json; // Necesario para PostAsJsonAsync
using System.Net.Http.Headers;
using Microsoft.VisualStudio.TestPlatform.TestHost;

namespace SafeVault.Tests
{
    [TestFixture]
    public class SecurityTests
    {
        private WebApplicationFactory<Program> _factory;
        private HttpClient _client;

        [OneTimeSetUp]
        public void OneTimeSetUp()
        {
            // Apunta a la clase Program del proyecto SafeVault
            _factory = new WebApplicationFactory<Program>();
            _client = _factory.CreateClient();
        }

        [OneTimeTearDown]
        public void OneTimeTearDown()
        {
            _client.Dispose();
            _factory.Dispose();
        }

        // (Actividad 1 y 3) Prueba de prevención de SQL Injection
        [Test]
        public async Task TestForSQLInjection_ShouldNotAllowHarmfulQuery()
        {
            // Simulamos un ataque de inyección SQL en el formulario
            // El payload intenta registrarse con un nombre de usuario que es una consulta
            var formData = new Dictionary<string, string>
            {
                { "username", "' OR '1'='1" }, // Payload de ataque SQLi
                { "email", "attacker@test.com" }
            };

            // Enviamos al endpoint /submit
            var response = await _client.PostAsync("/submit", new FormUrlEncodedContent(formData));

            // Verificación:
            // 1. La aplicación NO debe fallar (ej. 500 Internal Server Error)
            response.EnsureSuccessStatusCode(); // Lanza error si no es 2xx
            Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);

            // 2. Verificamos que el payload malicioso fue TRATADO COMO TEXTO LITERAL
            // La consulta parametrizada lo habrá insertado tal cual.
            var userResponse = await _client.GetAsync("/users/' OR '1'='1");
            Assert.AreEqual(HttpStatusCode.OK, userResponse.StatusCode);
        }

        // (Actividad 1 y 3) Prueba de prevención de XSS (Cross-Site Scripting)
        [Test]
        public async Task TestForXSS_ShouldSanitizeHtml()
        {
            // Simulamos un ataque XSS en el formulario
            var maliciousScript = "<script>alert('XSS');</script>";
            var safeUsername = "xss_user";
            var formData = new Dictionary<string, string>
            {
                { "username", safeUsername },
                { "email", $"test@{maliciousScript}.com" } // Inyectamos script en el email
            };

            await _client.PostAsync("/submit", new FormUrlEncodedContent(formData));

            // Verificación:
            // Recuperamos el usuario y comprobamos que el script fue limpiado (sanitizado)
            var userResponse = await _client.GetAsync($"/users/{safeUsername}");
            var content = await userResponse.Content.ReadAsStringAsync();

            // El sanitizador habrá eliminado la etiqueta <script>
            Assert.IsFalse(content.Contains("<script>"));
            // Debería quedar solo el email limpio
            Assert.IsTrue(content.Contains("test@.com"));
        }

        // (Actividad 2) Prueba de Autenticación (Login)
        [Test]
        public async Task TestAuthentication_ShouldReturnTokenForValidCredentials()
        {
            // Usamos los usuarios creados en Program.cs

            // 1. Intento fallido
            var loginFailData = new { Username = "admin", Password = "wrongpassword" };
            var responseFail = await _client.PostAsJsonAsync("/api/auth/login", loginFailData);
            Assert.AreEqual(HttpStatusCode.Unauthorized, responseFail.StatusCode);

            // 2. Intento exitoso
            var loginSuccessData = new { Username = "admin", Password = "admin123" };
            var responseSuccess = await _client.PostAsJsonAsync("/api/auth/login", loginSuccessData);
            Assert.AreEqual(HttpStatusCode.OK, responseSuccess.StatusCode);

            // Verificamos que nos devuelve un token
            var content = await responseSuccess.Content.ReadAsStringAsync();
            Assert.IsTrue(content.Contains("\"token\":"));
        }

        // (Actividad 2) Prueba de Autorización (RBAC)
        [Test]
        public async Task TestAuthorization_RBAC_ShouldBlockNonAdmins()
        {
            // 1. Obtenemos token de un 'User' (no-admin)
            var loginData = new { Username = "user", Password = "user123" };
            var loginResponse = await _client.PostAsJsonAsync("/api/auth/login", loginData);
            var tokenData = await loginResponse.Content.ReadFromJsonAsync<TokenResponse>();

            // 2. Intentamos acceder al endpoint /admin con el token de 'User'
            _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokenData.Token);
            var adminResponse = await _client.GetAsync("/admin");

            // Verificación: Debe ser Prohibido (Forbidden)
            Assert.AreEqual(HttpStatusCode.Forbidden, adminResponse.StatusCode);

            // 3. Obtenemos token de un 'Admin'
            var adminLoginData = new { Username = "admin", Password = "admin123" };
            var adminLoginResponse = await _client.PostAsJsonAsync("/api/auth/login", adminLoginData);
            var adminTokenData = await adminLoginResponse.Content.ReadFromJsonAsync<TokenResponse>();

            // 4. Intentamos acceder a /admin con token de 'Admin'
            _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminTokenData.Token);
            var adminOkResponse = await _client.GetAsync("/admin");

            // Verificación: Debe ser Exitoso (OK)
            Assert.AreEqual(HttpStatusCode.OK, adminOkResponse.StatusCode);
        }

        // Clase de ayuda para deserializar el token
        private class TokenResponse { public string Token { get; set; } }
    }
}