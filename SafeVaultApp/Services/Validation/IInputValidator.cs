namespace SafeVaultApp.Services.Validation;

/// <summary>
/// Interface for input validation operations.
/// Ensures all user input is validated before processing.
/// OWASP A03:2021 - Injection protection.
/// </summary>
public interface IInputValidator
{
    /// <summary>
    /// Validates if input contains only safe characters.
    /// </summary>
    /// <param name="input">The string to validate.</param>
    /// <returns>True if input is valid, false otherwise.</returns>
    bool IsValidInput(string input);

    /// <summary>
    /// Sanitizes input by removing dangerous characters.
    /// </summary>
    /// <param name="input">The string to sanitize.</param>
    /// <returns>Sanitized string with only safe characters.</returns>
    string SanitizeInput(string input);

    /// <summary>
    /// Validates username according to application rules.
    /// </summary>
    /// <param name="username">The username to validate.</param>
    /// <returns>Validation result with success status and error message if any.</returns>
    (bool IsValid, string? ErrorMessage) ValidateUsername(string username);

    /// <summary>
    /// Validates password according to security requirements.
    /// </summary>
    /// <param name="password">The password to validate.</param>
    /// <returns>Validation result with success status and error message if any.</returns>
    (bool IsValid, string? ErrorMessage) ValidatePassword(string password);
}
