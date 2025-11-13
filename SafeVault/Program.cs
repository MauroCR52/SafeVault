using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Data.Sqlite;
using Microsoft.IdentityModel.Tokens;
using System.Text;
using Dapper;
using static Ganss.Xss.HtmlSanitizer;
using SafeVault.Services;
using Ganss.Xss;

var builder = WebApplication.CreateBuilder(args);

// --- 1. Configurar Servicios ---

// (Actividad 1 y 3) Servicio para sanitizar HTML (Prevenir XSS)
builder.Services.AddSingleton<IHtmlSanitizer>(new HtmlSanitizer());

// Servicio para generar tokens
builder.Services.AddScoped<TokenService>();

// Configurar la Base de Datos (SQLite)
var connectionString = builder.Configuration.GetConnectionString("DefaultConnection") ?? "DataSource=app.db";
builder.Services.AddScoped<SqliteConnection>(_ => new SqliteConnection(connectionString));

// (Actividad 2) Configurar Autenticación JWT
var key = Encoding.ASCII.GetBytes(builder.Configuration["Jwt:Key"]!);
builder.Services.AddAuthentication(options =>
{
    options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
})
.AddJwtBearer(options =>
{
    options.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuerSigningKey = true,
        IssuerSigningKey = new SymmetricSecurityKey(key),
        ValidateIssuer = false, // En una app real, esto sería true
        ValidateAudience = false // En una app real, esto sería true
    };
});

// (Actividad 2) Configurar Autorización (para RBAC)
builder.Services.AddAuthorization();

// Servicios estándar de API
builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

var app = builder.Build();

// --- 2. Configurar el "Pipeline" (Middleware) ---

if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

app.UseRouting(); // Importante: Routing primero

// (Actividad 2) Habilitar Autenticación y Autorización
app.UseAuthentication();
app.UseAuthorization();

app.MapControllers(); // Mapea los controladores

// --- 3. Inicializar Base de Datos ---
// Esto crea la tabla y los usuarios de ejemplo al iniciar la app
using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<SqliteConnection>();
    db.Open();
    var createTableSql = File.ReadAllText("database.sql");
    db.Execute(createTableSql);

    // (Actividad 2) Crear usuarios de ejemplo (Admin y User)
    var adminUser = db.QuerySingleOrDefault<int>("SELECT 1 FROM Users WHERE Username = 'admin'");
    if (adminUser == 0)
    {
        db.Execute(@"
            INSERT INTO Users (Username, Email, PasswordHash, Role) VALUES 
            ('admin', 'admin@safe.com', @AdminHash, 'Admin'),
            ('user', 'user@safe.com', @UserHash, 'User');",
            new
            {
                AdminHash = BCrypt.Net.BCrypt.HashPassword("admin123"),
                UserHash = BCrypt.Net.BCrypt.HashPassword("user123")
            });
    }
}

app.Run();

// Hacemos la clase Program pública para que el proyecto de Pruebas pueda verla.
public partial class Program { }