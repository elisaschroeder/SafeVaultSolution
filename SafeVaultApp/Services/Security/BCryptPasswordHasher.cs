using BCrypt.Net;

namespace SafeVaultApp.Services.Security;

/// <summary>
/// Implements password hashing using BCrypt algorithm.
/// BCrypt is a modern, adaptive password hashing function designed to be slow
/// and resistant to rainbow table and brute-force attacks.
/// OWASP A02:2021 - Cryptographic Failures: Uses industry-standard BCrypt with salt.
/// </summary>
public class BCryptPasswordHasher : IPasswordHasher
{
    // BCrypt work factor (cost parameter)
    // Higher values = more secure but slower
    // 12 is a good balance between security and performance
    private const int WorkFactor = 12;

    #region IPasswordHasher Implementation

    /// <inheritdoc/>
    /// <remarks>
    /// BCrypt automatically generates a unique salt for each password and includes it in the hash.
    /// The work factor of 12 means 2^12 (4096) iterations, making brute-force attacks extremely slow.
    /// OWASP Recommendation: Use adaptive hashing functions like BCrypt, Argon2, or PBKDF2.
    /// </remarks>
    public string HashPassword(string password)
    {
        if (string.IsNullOrEmpty(password))
        {
            throw new ArgumentException("Password cannot be null or empty", nameof(password));
        }

        // BCrypt.HashPassword automatically:
        // 1. Generates a cryptographically secure random salt
        // 2. Applies the hash function with the specified work factor
        // 3. Returns a string containing algorithm version, cost, salt, and hash
        return BCrypt.Net.BCrypt.HashPassword(password, WorkFactor);
    }

    /// <inheritdoc/>
    /// <remarks>
    /// BCrypt.Verify performs constant-time comparison to prevent timing attacks.
    /// It extracts the salt and work factor from the stored hash automatically.
    /// OWASP A02:2021 - Secure password verification resistant to timing attacks.
    /// </remarks>
    public bool VerifyPassword(string password, string hashedPassword)
    {
        if (string.IsNullOrEmpty(password))
        {
            return false;
        }

        if (string.IsNullOrEmpty(hashedPassword))
        {
            return false;
        }

        try
        {
            // BCrypt.Verify:
            // 1. Extracts the salt and parameters from the stored hash
            // 2. Hashes the provided password with the same salt
            // 3. Performs constant-time comparison of the hashes
            return BCrypt.Net.BCrypt.Verify(password, hashedPassword);
        }
        catch
        {
            // If verification fails due to invalid hash format or other issues,
            // return false instead of throwing to prevent information leakage
            return false;
        }
    }

    #endregion
}
