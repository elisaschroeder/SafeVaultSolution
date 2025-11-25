using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SafeVaultApp.Models;
using SafeVaultApp.Services.Authentication;
using SafeVaultApp.Services.Validation;
using System.ComponentModel.DataAnnotations;

namespace SafeVaultApp.Pages;

/// <summary>
/// Page model for the login page.
/// Handles user authentication with input validation and security logging.
/// Follows MVC pattern separation of concerns.
/// </summary>
public class IndexModel : PageModel
{
    #region Private Fields

    private readonly ILogger<IndexModel> _logger;
    private readonly IAuthenticationService _authenticationService;
    private readonly IInputValidator _inputValidator;

    #endregion

    #region Properties

    // OWASP A03:2021 - Injection: Input validation with data annotations
    /// <summary>
    /// Gets or sets the username for login.
    /// Bound from form POST request.
    /// </summary>
    [BindProperty]
    [Required(ErrorMessage = "Username is required")]
    [StringLength(50, MinimumLength = 3, ErrorMessage = "Username must be between 3 and 50 characters")]
    [RegularExpression(@"^[a-zA-Z0-9@#$]+$", ErrorMessage = "Username contains invalid characters")]
    [Display(Name = "Username")]
    public string Username { get; set; } = string.Empty;
    
    /// <summary>
    /// Gets or sets the password for login.
    /// Bound from form POST request.
    /// </summary>
    [BindProperty]
    [Required(ErrorMessage = "Password is required")]
    [StringLength(100, MinimumLength = 3, ErrorMessage = "Password must be between 3 and 100 characters")]
    [DataType(DataType.Password)]
    [Display(Name = "Password")]
    public string Password { get; set; } = string.Empty;
    
    /// <summary>
    /// Gets whether the user is currently logged in.
    /// </summary>
    public bool IsLoggedIn { get; set; }
    
    /// <summary>
    /// Gets the current user's role if logged in.
    /// </summary>
    public string UserRole { get; set; } = string.Empty;
    
    /// <summary>
    /// Gets the current username if logged in.
    /// </summary>
    public string CurrentUsername { get; set; } = string.Empty;

    #endregion

    #region Constructor

    /// <summary>
    /// Initializes a new instance of the IndexModel.
    /// Uses Dependency Injection for service resolution.
    /// </summary>
    /// <param name="logger">Logger for audit trail and diagnostics.</param>
    /// <param name="authenticationService">Service for authentication operations.</param>
    /// <param name="inputValidator">Service for input validation.</param>
    public IndexModel(
        ILogger<IndexModel> logger,
        IAuthenticationService authenticationService,
        IInputValidator inputValidator)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _authenticationService = authenticationService ?? throw new ArgumentNullException(nameof(authenticationService));
        _inputValidator = inputValidator ?? throw new ArgumentNullException(nameof(inputValidator));
    }

    #endregion

    #region Page Handlers

    /// <summary>
    /// Handles GET requests to the login page.
    /// Logs page access for security monitoring.
    /// OWASP A09:2021 - Security Logging and Monitoring.
    /// </summary>
    public void OnGet()
    {
        // Check if user is already logged in
        CurrentUsername = HttpContext.Session.GetString("Username") ?? string.Empty;
        UserRole = HttpContext.Session.GetString("Role") ?? string.Empty;
        IsLoggedIn = !string.IsNullOrEmpty(CurrentUsername);
        
        _logger.LogInformation(
            "Login page accessed from IP: {IpAddress}", 
            HttpContext.Connection.RemoteIpAddress);
    }

    /// <summary>
    /// Handles POST requests for user login.
    /// Implements multi-layer validation and authentication with security logging.
    /// OWASP A04:2021 - Insecure Design: Rate limiting applied via account lockout.
    /// OWASP A01:2021 - Broken Access Control: CSRF protection enabled at page level.
    /// </summary>
    /// <returns>Page result with authentication status message.</returns>
    public async Task<IActionResult> OnPostAsync()
    {
        var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString();
        
        // OWASP A09:2021 - Security Logging and Monitoring
        _logger.LogInformation(
            "Login attempt from IP: {IpAddress} for username: {Username}", 
            ipAddress, 
            Username);

        // OWASP A07:2021 - Identification and Authentication Failures
        // Server-side validation - never trust client input
        if (!ModelState.IsValid)
        {
            TempData["Message"] = "Invalid input. Please check your entries.";
            _logger.LogWarning(
                "Invalid ModelState for username: {Username} from IP: {IpAddress}", 
                Username, 
                ipAddress);
            return Page();
        }

        // OWASP A03:2021 - Injection: Sanitize inputs before processing
        Username = _inputValidator.SanitizeInput(Username);
        Password = _inputValidator.SanitizeInput(Password);

        // Additional validation after sanitization
        var (isUsernameValid, usernameError) = _inputValidator.ValidateUsername(Username);
        var (isPasswordValid, passwordError) = _inputValidator.ValidatePassword(Password);

        if (!isUsernameValid || !isPasswordValid)
        {
            var errorMessage = usernameError ?? passwordError ?? "Invalid input format";
            TempData["Message"] = errorMessage;
            
            _logger.LogWarning(
                "Input validation failed for username: {Username} from IP: {IpAddress}. Error: {Error}",
                Username,
                ipAddress,
                errorMessage);
            return Page();
        }

        try
        {
            // OWASP A03:2021 - Injection: Using parameterized queries via EF Core
            // OWASP A07:2021 - Authentication: Secure authentication with lockout
            var (isSuccess, message, user) = await _authenticationService.AuthenticateAsync(
                Username, 
                Password, 
                ipAddress);
            
            if (isSuccess && user != null)
            {
                // OWASP A07:2021 - Identification and Authentication Failures
                // OWASP A01:2021 - Broken Access Control
                // Create secure session with minimal information including role for authorization
                HttpContext.Session.SetString("Username", user.Username);
                HttpContext.Session.SetString("UserId", user.Id.ToString());
                HttpContext.Session.SetString("Role", user.Role);
                HttpContext.Session.SetString("LoginTime", DateTime.UtcNow.ToString("o"));
                
                // OWASP A09:2021 - Security Logging
                _logger.LogInformation(
                    "Successful login for user: {Username} with role: {Role} from IP: {IpAddress}", 
                    Username,
                    user.Role,
                    ipAddress);
                
                // Redirect based on role
                if (user.Role == "Admin")
                {
                    return RedirectToPage("/AdminDashboard");
                }
                else
                {
                    return RedirectToPage("/Privacy");
                }
            }
            else
            {
                TempData["Message"] = message;
                
                // OWASP A09:2021 - Security Logging
                _logger.LogWarning(
                    "Failed login attempt for user: {Username} from IP: {IpAddress}. Reason: {Reason}",
                    Username,
                    ipAddress,
                    message);
            }
        }
        catch (Exception ex)
        {
            // OWASP A09:2021 - Security Logging and Monitoring
            // OWASP A05:2021 - Security Misconfiguration: Don't expose detailed error messages
            _logger.LogError(
                ex, 
                "Error during login attempt for user: {Username} from IP: {IpAddress}", 
                Username, 
                ipAddress);
            
            TempData["Message"] = "An error occurred. Please try again later.";
        }
        
        return Page();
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

    #endregion
}

