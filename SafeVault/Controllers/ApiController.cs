using Microsoft.AspNetCore.Mvc;
using SafeVault.Models;
using Microsoft.Data.Sqlite;
using Dapper;
using static Ganss.Xss.HtmlSanitizer;
using Microsoft.AspNetCore.Authorization;
using Ganss.Xss;

namespace SafeVault.Controllers
{
    [ApiController]
    [Route("/")] // Ruta base (raíz)
    public class ApiController : ControllerBase
    {
        private readonly SqliteConnection _db;
        private readonly IHtmlSanitizer _sanitizer;

        public ApiController(SqliteConnection db, IHtmlSanitizer sanitizer)
        {
            _db = db;
            _sanitizer = sanitizer;
        }

        // (Actividad 1 y 3) Endpoint para el formulario webform.html
        // [FromForm] es crucial para que lea el HTML
        [HttpPost("submit")]
        public async Task<IActionResult> SubmitForm([FromForm] string username, [FromForm] string email)
        {
            // (Actividad 1 y 3 - Arreglo XSS)
            // Sanitizamos la entrada para remover scripts peligrosos.
            var sanitizedUsername = _sanitizer.Sanitize(username);
            var sanitizedEmail = _sanitizer.Sanitize(email);

            // (Actividad 1 y 3 - Arreglo SQL Injection)
            // Usamos consultas parametrizadas (el @Username).
            // NUNCA uses: "INSERT INTO ... VALUES ('" + sanitizedUsername + "')"
            var sql = "INSERT INTO Users (Username, Email, PasswordHash, Role) VALUES (@Username, @Email, @Hash, 'User')";

            try
            {
                await _db.ExecuteAsync(sql, new
                {
                    Username = sanitizedUsername,
                    Email = sanitizedEmail,
                    Hash = BCrypt.Net.BCrypt.HashPassword("defaultpass123") // Pass por defecto
                });
                return Ok("Usuario creado (de forma segura).");
            }
            catch (Exception ex)
            {
                // Manejar error (ej. usuario duplicado)
                return BadRequest(ex.Message);
            }
        }

        // (Actividad 2) Endpoint de Autorización (RBAC)
        // Solo los usuarios con el rol "Admin" pueden acceder.
        [HttpGet("admin")]
        [Authorize(Roles = "Admin")] // <-- Magia del RBAC
        public IActionResult AdminDashboard()
        {
            return Ok("Bienvenido, Administrador.");
        }

        // Endpoint de ayuda para verificar los datos (útil para pruebas)
        [HttpGet("users/{username}")]
        [AllowAnonymous] // Cualquiera puede verlo
        public async Task<IActionResult> GetUser(string username)
        {
            var user = await _db.QuerySingleOrDefaultAsync<User>("SELECT * FROM Users WHERE Username = @Username", new { username });
            return user != null ? Ok(user) : NotFound();
        }
    }
}