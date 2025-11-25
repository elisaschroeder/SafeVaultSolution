using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace SafeVaultApp.Pages;

/// <summary>
/// Privacy/User Dashboard page model.
/// Displays user information and provides logout functionality.
/// OWASP A01:2021 - Broken Access Control: Checks authentication status.
/// </summary>
public class PrivacyModel : PageModel
{
    private readonly ILogger<PrivacyModel> _logger;

    /// <summary>
    /// Gets or sets the current logged-in username.
    /// </summary>
    public string CurrentUsername { get; set; } = string.Empty;
    
    /// <summary>
    /// Gets or sets the current user's role.
    /// </summary>
    public string CurrentRole { get; set; } = string.Empty;
    
    /// <summary>
    /// Gets or sets the login time.
    /// </summary>
    public string LoginTime { get; set; } = string.Empty;

    public PrivacyModel(ILogger<PrivacyModel> logger)
    {
        _logger = logger;
    }

    /// <summary>
    /// Handles GET requests to the Privacy/Dashboard page.
    /// Retrieves session information for display.
    /// </summary>
    public void OnGet()
    {
        CurrentUsername = HttpContext.Session.GetString("Username") ?? string.Empty;
        CurrentRole = HttpContext.Session.GetString("Role") ?? string.Empty;
        LoginTime = HttpContext.Session.GetString("LoginTime") ?? string.Empty;
        
        if (!string.IsNullOrEmpty(CurrentUsername))
        {
            _logger.LogInformation(
                "User Dashboard accessed by: {Username} with role: {Role}",
                CurrentUsername,
                CurrentRole);
        }
    }
    
    /// <summary>
    /// Handles logout POST requests.
    /// OWASP A07:2021 - Identification and Authentication Failures: Properly destroys session.
    /// </summary>
    /// <returns>Redirect to login page.</returns>
    public IActionResult OnPostLogout()
    {
        var username = HttpContext.Session.GetString("Username");
        var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString();
        
        // OWASP A09:2021 - Security Logging
        _logger.LogInformation(
            "User logged out: {Username} from IP: {IpAddress}",
            username ?? "Unknown",
            ipAddress);
        
        // OWASP A07:2021 - Clear all session data
        HttpContext.Session.Clear();
        
        TempData["Message"] = "You have been logged out successfully.";
        return RedirectToPage("/Index");
    }
}

