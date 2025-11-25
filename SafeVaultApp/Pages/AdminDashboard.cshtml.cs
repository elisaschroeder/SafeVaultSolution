using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using SafeVaultApp.Models;

namespace SafeVaultApp.Pages;

/// <summary>
/// Admin Dashboard page model with role-based authorization.
/// OWASP A01:2021 - Broken Access Control: Implements proper authorization checks.
/// OWASP A09:2021 - Security Logging: Logs all access attempts.
/// </summary>
public class AdminDashboardModel : PageModel
{
    #region Private Fields

    private readonly ApplicationDbContext _context;
    private readonly ILogger<AdminDashboardModel> _logger;

    #endregion

    #region Properties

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
    
    /// <summary>
    /// Gets or sets the list of all users for admin management.
    /// </summary>
    public List<User> Users { get; set; } = new();
    
    /// <summary>
    /// Gets or sets the total number of users.
    /// </summary>
    public int TotalUsers { get; set; }
    
    /// <summary>
    /// Gets or sets the number of active users.
    /// </summary>
    public int ActiveUsers { get; set; }
    
    /// <summary>
    /// Gets or sets the number of locked users.
    /// </summary>
    public int LockedUsers { get; set; }

    #endregion

    #region Constructor

    /// <summary>
    /// Initializes a new instance of the AdminDashboardModel.
    /// </summary>
    /// <param name="context">Database context for user data access.</param>
    /// <param name="logger">Logger for security audit trail.</param>
    public AdminDashboardModel(ApplicationDbContext context, ILogger<AdminDashboardModel> logger)
    {
        _context = context ?? throw new ArgumentNullException(nameof(context));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    #endregion

    #region Page Handlers

    /// <summary>
    /// Handles GET requests to the Admin Dashboard.
    /// OWASP A01:2021 - Broken Access Control: Verifies admin role before allowing access.
    /// </summary>
    /// <returns>Page result or redirect to login if unauthorized.</returns>
    public async Task<IActionResult> OnGetAsync()
    {
        var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString();
        
        // OWASP A01:2021 - Broken Access Control
        // Check if user is logged in
        var username = HttpContext.Session.GetString("Username");
        var role = HttpContext.Session.GetString("Role");
        
        if (string.IsNullOrEmpty(username) || string.IsNullOrEmpty(role))
        {
            // OWASP A09:2021 - Security Logging
            _logger.LogWarning(
                "Unauthorized access attempt to Admin Dashboard from IP: {IpAddress}", 
                ipAddress);
            
            TempData["Message"] = "Please log in to access this page.";
            return RedirectToPage("/Index");
        }
        
        // OWASP A01:2021 - Broken Access Control
        // Verify user has Admin role
        if (role != "Admin")
        {
            // OWASP A09:2021 - Security Logging
            _logger.LogWarning(
                "Unauthorized access attempt to Admin Dashboard by user: {Username} with role: {Role} from IP: {IpAddress}",
                username,
                role,
                ipAddress);
            
            TempData["Message"] = "Access denied. You do not have permission to access this page.";
            return RedirectToPage("/Privacy");
        }
        
        // User is authorized as Admin
        CurrentUsername = username;
        CurrentRole = role;
        LoginTime = HttpContext.Session.GetString("LoginTime") ?? "Unknown";
        
        // Load user statistics
        Users = await _context.Users
            .OrderBy(u => u.Username)
            .ToListAsync();
        
        TotalUsers = Users.Count;
        ActiveUsers = Users.Count(u => u.IsActive && !u.IsLocked());
        LockedUsers = Users.Count(u => u.IsLocked());
        
        // OWASP A09:2021 - Security Logging
        _logger.LogInformation(
            "Admin Dashboard accessed by user: {Username} from IP: {IpAddress}",
            username,
            ipAddress);
        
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
