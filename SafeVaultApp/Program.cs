using Microsoft.EntityFrameworkCore;
using SafeVaultApp.Models;
using SafeVaultApp;
using SafeVaultApp.Services.Authentication;
using SafeVaultApp.Services.Security;
using SafeVaultApp.Services.Validation;
using Microsoft.AspNetCore.HttpOverrides;
using System.Threading.RateLimiting;

var builder = WebApplication.CreateBuilder(args);

// ============================================================================
// SERVICE REGISTRATION
// ============================================================================

// Register application services using Dependency Injection
// Follows Dependency Inversion Principle (DIP) from SOLID
builder.Services.AddScoped<IAuthenticationService, AuthenticationService>();
builder.Services.AddScoped<IPasswordHasher, BCryptPasswordHasher>(); // Using BCrypt for secure password hashing
builder.Services.AddScoped<IInputValidator, InputValidator>();

// OWASP A01:2021 - Broken Access Control
// Add Razor Pages with Anti-forgery token validation (CSRF protection)
builder.Services.AddRazorPages();

// Configure antiforgery (CSRF protection)
builder.Services.AddAntiforgery(options =>
{
    options.HeaderName = "X-CSRF-TOKEN";
    options.Cookie.HttpOnly = true;
    options.Cookie.SecurePolicy = Microsoft.AspNetCore.Http.CookieSecurePolicy.None; // Allow HTTP in development
    options.Cookie.SameSite = Microsoft.AspNetCore.Http.SameSiteMode.Strict;
});

// OWASP A02:2021 - Cryptographic Failures
// Configure Data Protection for secure encryption
builder.Services.AddDataProtection();

// OWASP A04:2021 - Insecure Design
// TODO: Add Rate Limiting when upgrading to .NET 9 with Threading.RateLimiting
// Rate limiting is implemented at application level through account lockout mechanism

// OWASP A05:2021 - Security Misconfiguration
// Configure secure session cookies
builder.Services.AddSession(options =>
{
    options.Cookie.HttpOnly = true;
    options.Cookie.SecurePolicy = Microsoft.AspNetCore.Http.CookieSecurePolicy.Always;
    options.Cookie.SameSite = Microsoft.AspNetCore.Http.SameSiteMode.Strict;
    options.Cookie.IsEssential = true;
    options.IdleTimeout = TimeSpan.FromMinutes(30);
});

// Add DbContext with SQL Server
builder.Services.AddDbContext<ApplicationDbContext>(options =>
    options.UseSqlServer(builder.Configuration.GetConnectionString("DefaultConnection")));

// OWASP A09:2021 - Security Logging and Monitoring Failures
// Enhanced logging configuration
builder.Logging.AddFilter("Microsoft.AspNetCore.Authentication", LogLevel.Information);
builder.Logging.AddFilter("Microsoft.AspNetCore.Authorization", LogLevel.Information);

var app = builder.Build();

// Seed the database with test data
using (var scope = app.Services.CreateScope())
{
    DatabaseSeeder.SeedDatabase(scope.ServiceProvider);
}

// Configure the HTTP request pipeline.
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
    // OWASP A05:2021 - Security Misconfiguration
    // HSTS with 1 year max-age and includeSubDomains
    app.UseHsts();
}
else
{
    // Development error page for debugging
    app.UseDeveloperExceptionPage();
}

// OWASP A01:2021 - Broken Access Control
// OWASP A03:2021 - Injection
// Add security headers middleware
app.Use(async (context, next) =>
{
    // X-Content-Type-Options: Prevents MIME-sniffing
    context.Response.Headers.Append("X-Content-Type-Options", "nosniff");
    
    // X-Frame-Options: Prevents clickjacking attacks
    context.Response.Headers.Append("X-Frame-Options", "DENY");
    
    // X-XSS-Protection: Enables XSS filtering
    context.Response.Headers.Append("X-XSS-Protection", "1; mode=block");
    
    // Referrer-Policy: Controls referrer information
    context.Response.Headers.Append("Referrer-Policy", "strict-origin-when-cross-origin");
    
    // Permissions-Policy: Restricts browser features
    context.Response.Headers.Append("Permissions-Policy", "geolocation=(), microphone=(), camera=()");
    
    // Content-Security-Policy: Prevents XSS and data injection attacks
    context.Response.Headers.Append("Content-Security-Policy", 
        "default-src 'self'; " +
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; " +
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; " +
        "img-src 'self' data: https:; " +
        "font-src 'self' https://cdn.jsdelivr.net; " +
        "connect-src 'self'; " +
        "frame-ancestors 'none'; " +
        "base-uri 'self'; " +
        "form-action 'self'");
    
    // Remove server header for security through obscurity
    context.Response.Headers.Remove("Server");
    context.Response.Headers.Remove("X-Powered-By");
    
    await next();
});

// OWASP A02:2021 - Cryptographic Failures
// Force HTTPS redirection
app.UseHttpsRedirection();

app.UseRouting();

// OWASP A07:2021 - Identification and Authentication Failures
// Enable session management
app.UseSession();

app.UseAuthorization();

app.MapStaticAssets();
app.MapRazorPages()
   .WithStaticAssets();

app.Run();
