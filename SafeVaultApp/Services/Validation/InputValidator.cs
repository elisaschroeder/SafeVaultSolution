using System.Text.RegularExpressions;

namespace SafeVaultApp.Services.Validation;

/// <summary>
/// Implements input validation logic to prevent injection attacks.
/// Follows Single Responsibility Principle - handles only validation concerns.
/// OWASP A03:2021 - Injection protection.
/// </summary>
public class InputValidator : IInputValidator
{
    #region Constants

    // Validation rules
    private const int MIN_USERNAME_LENGTH = 3;
    private const int MAX_USERNAME_LENGTH = 50;
    private const int MIN_PASSWORD_LENGTH = 3;
    private const int MAX_PASSWORD_LENGTH = 100;
    
    // Regex patterns - compiled for performance
    private static readonly Regex SafeCharactersRegex = new(
        @"^[a-zA-Z0-9@#$]+$", 
        RegexOptions.Compiled);
    
    private static readonly Regex RemoveUnsafeCharactersRegex = new(
        @"[^a-zA-Z0-9@#$]", 
        RegexOptions.Compiled);

    #endregion

    #region Public Methods

    /// <inheritdoc/>
    /// <remarks>
    /// Validates input against:
    /// 1. Null/empty/whitespace check
    /// 2. Length constraints (3-100 characters)
    /// 3. Character whitelist (alphanumeric + @#$)
    /// 
    /// This prevents:
    /// - SQL Injection: ' OR '1'='1
    /// - XSS: &lt;script&gt;alert('xss')&lt;/script&gt;
    /// - Command Injection: ; rm -rf /
    /// </remarks>
    public bool IsValidInput(string input)
    {
        // Null, empty, or whitespace check
        if (string.IsNullOrWhiteSpace(input))
        {
            return false;
        }

        // Length validation
        if (input.Length < MIN_USERNAME_LENGTH || input.Length > MAX_PASSWORD_LENGTH)
        {
            return false;
        }

        // Character whitelist validation
        // Only allows: a-z, A-Z, 0-9, @, #, $
        return SafeCharactersRegex.IsMatch(input);
    }

    /// <inheritdoc/>
    /// <remarks>
    /// Removes all characters except alphanumeric and @#$.
    /// Acts as a defensive layer even after validation.
    /// Defense in depth principle.
    /// </remarks>
    public string SanitizeInput(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return string.Empty;
        }

        // Remove all characters not in the whitelist
        return RemoveUnsafeCharactersRegex.Replace(input, string.Empty);
    }

    /// <inheritdoc/>
    /// <remarks>
    /// Username validation rules:
    /// - Length: 3-50 characters
    /// - Characters: alphanumeric + @#$
    /// - No whitespace
    /// </remarks>
    public (bool IsValid, string? ErrorMessage) ValidateUsername(string username)
    {
        if (string.IsNullOrWhiteSpace(username))
        {
            return (false, "Username is required");
        }

        if (username.Length < MIN_USERNAME_LENGTH)
        {
            return (false, $"Username must be at least {MIN_USERNAME_LENGTH} characters");
        }

        if (username.Length > MAX_USERNAME_LENGTH)
        {
            return (false, $"Username cannot exceed {MAX_USERNAME_LENGTH} characters");
        }

        if (!SafeCharactersRegex.IsMatch(username))
        {
            return (false, "Username contains invalid characters. Only letters, numbers, @, #, and $ are allowed");
        }

        return (true, null);
    }

    /// <inheritdoc/>
    /// <remarks>
    /// Password validation rules:
    /// - Length: 3-100 characters (relaxed for demo, should be 8+ in production)
    /// - Characters: alphanumeric + @#$
    /// 
    /// TODO for production:
    /// - Minimum 8 characters
    /// - Require uppercase + lowercase
    /// - Require at least one digit
    /// - Require at least one special character
    /// - Check against common password lists
    /// </remarks>
    public (bool IsValid, string? ErrorMessage) ValidatePassword(string password)
    {
        if (string.IsNullOrWhiteSpace(password))
        {
            return (false, "Password is required");
        }

        if (password.Length < MIN_PASSWORD_LENGTH)
        {
            return (false, $"Password must be at least {MIN_PASSWORD_LENGTH} characters");
        }

        if (password.Length > MAX_PASSWORD_LENGTH)
        {
            return (false, $"Password cannot exceed {MAX_PASSWORD_LENGTH} characters");
        }

        if (!SafeCharactersRegex.IsMatch(password))
        {
            return (false, "Password contains invalid characters. Only letters, numbers, @, #, and $ are allowed");
        }

        return (true, null);
    }

    #endregion
}
