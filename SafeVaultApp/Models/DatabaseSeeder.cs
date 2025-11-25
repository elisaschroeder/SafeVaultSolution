using Microsoft.EntityFrameworkCore;
using SafeVaultApp.Models;
using SafeVaultApp.Services.Security;
using System.Security.Cryptography;
using System.Text;

namespace SafeVaultApp;

/// <summary>
/// Seeds the database with initial test data for development and testing purposes.
/// OWASP A02:2021 - Cryptographic Failures: Uses injected password hasher for consistency.
/// </summary>
public class DatabaseSeeder
{
    /// <summary>
    /// Seeds the database with test users if no users exist.
    /// Creates users with various account states (active, locked) for testing scenarios.
    /// </summary>
    /// <param name="serviceProvider">Service provider for resolving dependencies.</param>
    /// <remarks>
    /// Test accounts created:
    /// - testuser/Test123$ (Active account)
    /// - admin/Admin123$ (Active account with admin privileges)
    /// - lockeduser/LockedPass789! (Locked account for lockout testing)
    /// WARNING: Only use in development/testing environments!
    /// </remarks>
    public static void SeedDatabase(IServiceProvider serviceProvider)
    {
        using var scope = serviceProvider.CreateScope();
        var context = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        var passwordHasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher>();
        
        // Check if users already exist
        if (context.Users.Any())
        {
            Console.WriteLine("Database already seeded.");
            return;
        }

        // OWASP A02:2021 - Cryptographic Failures
        // Use BCrypt password hasher service for secure, adaptive hashing with automatic salting
        
        // Create test user - Active account with User role
        var testUser = new User
        {
            Username = "testuser",
            Email = "test@example.com",
            PasswordHash = passwordHasher.HashPassword("Test123$"),
            Role = "User",
            CreatedAt = DateTime.UtcNow,
            IsActive = true,
            FailedLoginAttempts = 0,
            LockedUntil = null
        };

        // Create admin user - Active account with Admin role
        var adminUser = new User
        {
            Username = "admin",
            Email = "admin@example.com",
            PasswordHash = passwordHasher.HashPassword("Admin123$"),
            Role = "Admin",
            CreatedAt = DateTime.UtcNow,
            IsActive = true,
            FailedLoginAttempts = 0,
            LockedUntil = null
        };

        // OWASP A04:2021 - Insecure Design
        // Create locked user for testing account lockout scenarios
        var lockedUser = new User
        {
            Username = "lockeduser",
            Email = "lockeduser@example.com",
            PasswordHash = passwordHasher.HashPassword("LockedPass789!"),
            Role = "User",
            CreatedAt = DateTime.UtcNow,
            IsActive = true,
            FailedLoginAttempts = 5,
            LockedUntil = DateTime.UtcNow.AddMinutes(15) // Locked for 15 minutes
        };

        context.Users.AddRange(testUser, adminUser, lockedUser);
        context.SaveChanges();
        
        Console.WriteLine("Database seeded successfully!");
        Console.WriteLine("Test accounts:");
        Console.WriteLine("  Username: testuser, Password: Test123$");
        Console.WriteLine("  Username: admin, Password: Admin123$");
        Console.WriteLine("  Username: lockeduser, Password: LockedPass789! (LOCKED for 15 minutes)");
        
        // OWASP A09:2021 - Security Logging and Monitoring
        Console.WriteLine("\nSECURITY WARNING: Test users have been seeded.");
        Console.WriteLine("Remove or change passwords before deploying to production!");
    }
}

