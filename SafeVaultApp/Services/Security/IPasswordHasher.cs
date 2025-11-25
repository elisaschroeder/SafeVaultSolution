namespace SafeVaultApp.Services.Security;

/// <summary>
/// Interface for password hashing operations.
/// Abstracts the hashing algorithm for easy replacement (e.g., upgrading from SHA256 to BCrypt).
/// Follows Dependency Inversion Principle (DIP) from SOLID principles.
/// </summary>
public interface IPasswordHasher
{
    /// <summary>
    /// Hashes a plain-text password.
    /// </summary>
    /// <param name="password">The plain-text password to hash.</param>
    /// <returns>The hashed password as a string.</returns>
    string HashPassword(string password);

    /// <summary>
    /// Verifies a plain-text password against a stored hash.
    /// </summary>
    /// <param name="password">The plain-text password to verify.</param>
    /// <param name="hashedPassword">The stored password hash.</param>
    /// <returns>True if the password matches the hash, false otherwise.</returns>
    bool VerifyPassword(string password, string hashedPassword);
}
