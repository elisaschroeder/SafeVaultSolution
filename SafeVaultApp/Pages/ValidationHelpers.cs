using Microsoft.EntityFrameworkCore;
using SafeVaultApp.Models;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

public static class ValidationHelpers
{
    /// <summary>
    /// Validates user login using Entity Framework Core LINQ queries (SQL injection safe)
    /// Implements OWASP A07:2021 - Identification and Authentication Failures protection
    /// </summary>
    public static async Task<(bool IsValid, string Message)> ValidateLoginAsync(ApplicationDbContext context, string username, string password, string? ipAddress = null)
    {
        // Validate inputs before processing
        if (!IsValidInput(username) || !IsValidInput(password))
        {
            return (false, "Invalid input format");
        }

        // Additional length checks to prevent buffer overflow attacks
        if (username.Length > 50 || password.Length > 100)
        {
            return (false, "Input exceeds maximum length");
        }

        // Hash the password
        string passwordHash = HashPassword(password);

        // Use EF Core LINQ query - completely safe from SQL injection
        // OWASP A03:2021 - Injection: Parameters are automatically parameterized by Entity Framework
        var user = await context.Users
            .Where(u => u.Username == username)
            .FirstOrDefaultAsync();

        if (user == null)
        {
            // User doesn't exist - use same message as invalid password
            // OWASP A07:2021 - Don't reveal if username exists
            return (false, "Invalid username or password");
        }

        // OWASP A07:2021 - Identification and Authentication Failures
        // Check if account is locked
        if (user.IsLocked())
        {
            var remainingTime = user.LockedUntil!.Value - DateTime.UtcNow;
            return (false, $"Account is locked. Try again in {remainingTime.Minutes} minutes.");
        }

        // Verify password
        if (user.PasswordHash != passwordHash)
        {
            // OWASP A07:2021 - Track failed login attempts
            user.FailedLoginAttempts++;
            user.LastFailedLoginAt = DateTime.UtcNow;

            // Lock account after 5 failed attempts
            if (user.FailedLoginAttempts >= 5)
            {
                user.LockedUntil = DateTime.UtcNow.AddMinutes(15);
            }

            await context.SaveChangesAsync();
            return (false, "Invalid username or password");
        }

        // Successful login
        // Reset failed login attempts
        user.FailedLoginAttempts = 0;
        user.LastLoginAt = DateTime.UtcNow;
        user.LastLoginIpAddress = ipAddress;
        user.LockedUntil = null;
        
        await context.SaveChangesAsync();
        return (true, "Login successful");
    }

    /// <summary>
    /// Validates input to allow only safe characters (letters, digits, @, #, $)
    /// Prevents injection attacks and malicious input
    /// </summary>
    public static bool IsValidInput(string input)
    {
        // Check for null, empty, or whitespace
        if (string.IsNullOrWhiteSpace(input))
        {
            return false;
        }

        // Enforce minimum and maximum length constraints
        if (input.Length < 3 || input.Length > 100)
        {
            return false;
        }

        // Only allow alphanumeric characters and specific special characters
        // This prevents SQL injection, XSS, and other injection attacks
        return Regex.IsMatch(input, @"^[a-zA-Z0-9@#$]+$", RegexOptions.Compiled);
    }

    /// <summary>
    /// Hashes password using SHA256
    /// Note: For production, consider using BCrypt, Argon2, or PBKDF2 with salt
    /// </summary>
    private static string HashPassword(string password)
    {
        using (var sha256 = SHA256.Create())
        {
            byte[] bytes = sha256.ComputeHash(Encoding.UTF8.GetBytes(password));
            return Convert.ToBase64String(bytes);
        }
    }

    /// <summary>
    /// Sanitizes string input by removing potentially dangerous characters
    /// Additional defense layer against injection attacks
    /// </summary>
    public static string SanitizeInput(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return string.Empty;
        }

        // Remove any characters that could be used for SQL injection
        // Keep only alphanumeric and safe special characters
        return Regex.Replace(input, @"[^a-zA-Z0-9@#$]", string.Empty);
    }
}

