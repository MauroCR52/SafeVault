using Microsoft.AspNetCore.Mvc;
using SafeVault.Models;
using SafeVault.Services;
using Microsoft.Data.Sqlite;
using Dapper;

namespace SafeVault.Controllers
{
    [ApiController]
    [Route("api/[controller]")] // Ruta será /api/Auth
    public class AuthController : ControllerBase
    {
        private readonly SqliteConnection _db;
        private readonly TokenService _tokenService;

        public AuthController(SqliteConnection db, TokenService tokenService)
        {
            _db = db;
            _tokenService = tokenService;
        }

        // (Actividad 2) Endpoint de Registro (para crear usuarios con hash)
        [HttpPost("register")]
        public async Task<IActionResult> Register(RegisterRequest req)
        {
            // (Actividad 2 - Hashing de contraseñas)
            // Usamos BCrypt para hashear la contraseña.
            var passwordHash = BCrypt.Net.BCrypt.HashPassword(req.Password);

            var sql = "INSERT INTO Users (Username, Email, PasswordHash, Role) VALUES (@Username, @Email, @PasswordHash, 'User')";
            try
            {
                await _db.ExecuteAsync(sql, new { req.Username, req.Email, PasswordHash = passwordHash });
                return Ok("Usuario registrado.");
            }
            catch (Exception ex)
            {
                return BadRequest("Error al registrar: " + ex.Message);
            }
        }

        // (Actividad 2) Endpoint de Autenticación (Login)
        [HttpPost("login")]
        public async Task<IActionResult> Login(LoginRequest req)
        {
            var user = await _db.QuerySingleOrDefaultAsync<User>("SELECT * FROM Users WHERE Username = @Username", new { req.Username });

            // (Actividad 2 - Verificación de Hash)
            if (user == null || !BCrypt.Net.BCrypt.Verify(req.Password, user.PasswordHash))
            {
                return Unauthorized("Credenciales inválidas."); // Error de autenticación
            }

            // (Actividad 2 - Creación de Token JWT)
            var token = _tokenService.GenerateToken(user);
            return Ok(new { Token = token });
        }
    }
}