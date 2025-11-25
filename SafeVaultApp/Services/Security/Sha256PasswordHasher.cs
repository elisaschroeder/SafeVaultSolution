using System.Security.Cryptography;
using System.Text;

namespace SafeVaultApp.Services.Security;

/// <summary>
/// SHA256 implementation of password hashing.
/// OWASP A02:2021 - Cryptographic Failures protection.
/// 
/// NOTE: For production use, replace with BCrypt, Argon2, or PBKDF2.
/// SHA256 is used here for educational purposes and should NOT be used
/// in production environments for password hashing.
/// </summary>
public class Sha256PasswordHasher : IPasswordHasher
{
    /// <inheritdoc/>
    /// <remarks>
    /// Uses SHA256 algorithm to hash passwords.
    /// WARNING: SHA256 alone is NOT recommended for production password hashing.
    /// Consider using:
    /// - BCrypt (BCrypt.Net-Next package)
    /// - Argon2 (Isopoh.Cryptography.Argon2 package)
    /// - PBKDF2 (built-in with Rfc2898DeriveBytes)
    /// </remarks>
    public string HashPassword(string password)
    {
        if (string.IsNullOrWhiteSpace(password))
        {
            throw new ArgumentException("Password cannot be null or empty", nameof(password));
        }

        using var sha256 = SHA256.Create();
        byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
        byte[] hashBytes = sha256.ComputeHash(passwordBytes);
        
        return Convert.ToBase64String(hashBytes);
    }

    /// <inheritdoc/>
    /// <remarks>
    /// Performs a constant-time comparison to prevent timing attacks.
    /// OWASP A04:2021 - Insecure Design protection.
    /// </remarks>
    public bool VerifyPassword(string password, string hashedPassword)
    {
        if (string.IsNullOrWhiteSpace(password) || string.IsNullOrWhiteSpace(hashedPassword))
        {
            return false;
        }

        try
        {
            var hashedInputPassword = HashPassword(password);
            
            // Use constant-time comparison to prevent timing attacks
            return CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(hashedInputPassword),
                Encoding.UTF8.GetBytes(hashedPassword));
        }
        catch
        {
            // Don't leak information about why verification failed
            return false;
        }
    }
}
