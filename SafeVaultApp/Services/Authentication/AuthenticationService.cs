using Microsoft.EntityFrameworkCore;
using SafeVaultApp.Models;
using SafeVaultApp.Services.Security;

namespace SafeVaultApp.Services.Authentication;

/// <summary>
/// Implements authentication logic with account lockout protection.
/// Follows Single Responsibility Principle (SRP) - handles only authentication concerns.
/// Implements OWASP A07:2021 - Identification and Authentication Failures protection.
/// </summary>
public class AuthenticationService : IAuthenticationService
{
    #region Private Fields

    private readonly ApplicationDbContext _context;
    private readonly IPasswordHasher _passwordHasher;
    private readonly ILogger<AuthenticationService> _logger;
    
    // Configuration constants for account lockout
    private const int MAX_FAILED_ATTEMPTS = 5;
    private const int LOCKOUT_DURATION_MINUTES = 15;

    #endregion

    #region Constructor

    /// <summary>
    /// Initializes a new instance of the AuthenticationService.
    /// Uses Dependency Injection for loose coupling.
    /// </summary>
    /// <param name="context">Database context for user data access.</param>
    /// <param name="passwordHasher">Service for password hashing operations.</param>
    /// <param name="logger">Logger for security audit trail.</param>
    public AuthenticationService(
        ApplicationDbContext context,
        IPasswordHasher passwordHasher,
        ILogger<AuthenticationService> logger)
    {
        _context = context ?? throw new ArgumentNullException(nameof(context));
        _passwordHasher = passwordHasher ?? throw new ArgumentNullException(nameof(passwordHasher));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    #endregion

    #region Public Methods

    /// <inheritdoc/>
    public async Task<(bool IsSuccess, string Message, User? User)> AuthenticateAsync(
        string username, 
        string password, 
        string? ipAddress = null)
    {
        try
        {
            // Retrieve user from database
            var user = await GetUserByUsernameAsync(username);
            
            if (user == null)
            {
                // OWASP A07:2021 - Don't reveal if username exists
                _logger.LogWarning(
                    "Authentication failed: User not found. Username: {Username}, IP: {IpAddress}", 
                    username, 
                    ipAddress);
                return (false, "Invalid username or password", null);
            }

            // Check for account lockout
            if (user.IsLocked())
            {
                var remainingTime = user.LockedUntil!.Value - DateTime.UtcNow;
                _logger.LogWarning(
                    "Authentication blocked: Account locked. Username: {Username}, IP: {IpAddress}", 
                    username, 
                    ipAddress);
                return (false, $"Account is locked. Try again in {remainingTime.Minutes} minutes.", null);
            }

            // Verify password
            if (!_passwordHasher.VerifyPassword(password, user.PasswordHash))
            {
                await HandleFailedLoginAttemptAsync(user, ipAddress);
                return (false, "Invalid username or password", null);
            }

            // Successful authentication
            await HandleSuccessfulLoginAsync(user, ipAddress);
            
            _logger.LogInformation(
                "Authentication successful. Username: {Username}, IP: {IpAddress}", 
                username, 
                ipAddress);
            
            return (true, "Login successful", user);
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex, 
                "Authentication error. Username: {Username}, IP: {IpAddress}", 
                username, 
                ipAddress);
            return (false, "An error occurred during authentication", null);
        }
    }

    /// <inheritdoc/>
    public async Task<bool> IsAccountLockedAsync(string username)
    {
        var user = await GetUserByUsernameAsync(username);
        return user?.IsLocked() ?? false;
    }

    /// <inheritdoc/>
    public async Task<bool> UnlockAccountAsync(string username)
    {
        try
        {
            var user = await GetUserByUsernameAsync(username);
            
            if (user == null)
            {
                return false;
            }

            user.LockedUntil = null;
            user.FailedLoginAttempts = 0;
            
            await _context.SaveChangesAsync();
            
            _logger.LogInformation("Account unlocked manually. Username: {Username}", username);
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error unlocking account. Username: {Username}", username);
            return false;
        }
    }

    #endregion

    #region Private Helper Methods

    /// <summary>
    /// Retrieves a user from the database by username.
    /// Uses EF Core LINQ for SQL injection protection.
    /// </summary>
    /// <param name="username">The username to search for.</param>
    /// <returns>The user if found, null otherwise.</returns>
    private async Task<User?> GetUserByUsernameAsync(string username)
    {
        return await _context.Users
            .Where(u => u.Username == username)
            .FirstOrDefaultAsync();
    }

    /// <summary>
    /// Handles the logic for a failed login attempt.
    /// Implements account lockout after maximum failed attempts.
    /// OWASP A04:2021 - Insecure Design protection.
    /// </summary>
    /// <param name="user">The user who failed authentication.</param>
    /// <param name="ipAddress">The IP address of the failed attempt.</param>
    private async Task HandleFailedLoginAttemptAsync(User user, string? ipAddress)
    {
        user.FailedLoginAttempts++;
        user.LastFailedLoginAt = DateTime.UtcNow;

        // Lock account if maximum attempts exceeded
        if (user.FailedLoginAttempts >= MAX_FAILED_ATTEMPTS)
        {
            user.LockedUntil = DateTime.UtcNow.AddMinutes(LOCKOUT_DURATION_MINUTES);
            
            _logger.LogWarning(
                "Account locked due to failed attempts. Username: {Username}, Attempts: {Attempts}, IP: {IpAddress}",
                user.Username,
                user.FailedLoginAttempts,
                ipAddress);
        }
        else
        {
            _logger.LogWarning(
                "Failed login attempt. Username: {Username}, Attempts: {Attempts}/{Max}, IP: {IpAddress}",
                user.Username,
                user.FailedLoginAttempts,
                MAX_FAILED_ATTEMPTS,
                ipAddress);
        }

        await _context.SaveChangesAsync();
    }

    /// <summary>
    /// Handles the logic for a successful login.
    /// Resets failed attempt counters and updates last login information.
    /// </summary>
    /// <param name="user">The successfully authenticated user.</param>
    /// <param name="ipAddress">The IP address of the successful login.</param>
    private async Task HandleSuccessfulLoginAsync(User user, string? ipAddress)
    {
        user.FailedLoginAttempts = 0;
        user.LastLoginAt = DateTime.UtcNow;
        user.LastLoginIpAddress = ipAddress;
        user.LockedUntil = null;
        
        await _context.SaveChangesAsync();
    }

    #endregion
}
