using SafeVaultApp.Models;

namespace SafeVaultApp.Services.Authentication;

/// <summary>
/// Interface for authentication service operations.
/// Defines the contract for user authentication and login management.
/// Follows Interface Segregation Principle (ISP) from SOLID principles.
/// </summary>
public interface IAuthenticationService
{
    /// <summary>
    /// Authenticates a user with provided credentials.
    /// </summary>
    /// <param name="username">The username attempting to log in.</param>
    /// <param name="password">The plain-text password to verify.</param>
    /// <param name="ipAddress">The IP address of the authentication attempt.</param>
    /// <returns>
    /// A tuple containing:
    /// - IsSuccess: Whether authentication was successful
    /// - Message: Descriptive message about the authentication result
    /// - User: The authenticated user object if successful, null otherwise
    /// </returns>
    Task<(bool IsSuccess, string Message, User? User)> AuthenticateAsync(
        string username, 
        string password, 
        string? ipAddress = null);

    /// <summary>
    /// Checks if a user account is currently locked.
    /// </summary>
    /// <param name="username">The username to check.</param>
    /// <returns>True if the account is locked, false otherwise.</returns>
    Task<bool> IsAccountLockedAsync(string username);

    /// <summary>
    /// Manually unlocks a user account.
    /// </summary>
    /// <param name="username">The username to unlock.</param>
    /// <returns>True if unlock was successful, false otherwise.</returns>
    Task<bool> UnlockAccountAsync(string username);
}
