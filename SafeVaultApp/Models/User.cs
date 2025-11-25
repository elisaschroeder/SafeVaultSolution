using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace SafeVaultApp.Models;

public class User
{
    [Key]
    public int Id { get; set; }
    
    [Required]
    [StringLength(50)]
    public string Username { get; set; } = string.Empty;
    
    [Required]
    [StringLength(256)]
    public string PasswordHash { get; set; } = string.Empty;
    
    [Required]
    [StringLength(100)]
    public string Email { get; set; } = string.Empty;
    
    // OWASP A01:2021 - Broken Access Control
    // Role-based authorization
    [Required]
    [StringLength(20)]
    public string Role { get; set; } = "User"; // Default role: User or Admin
    
    public bool IsActive { get; set; } = true;
    
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    
    public DateTime? LastLoginAt { get; set; }
    
    // OWASP A07:2021 - Identification and Authentication Failures
    // Account lockout mechanism
    public int FailedLoginAttempts { get; set; } = 0;
    
    public DateTime? LockedUntil { get; set; }
    
    public DateTime? LastFailedLoginAt { get; set; }
    
    public string? LastLoginIpAddress { get; set; }
    
    // Helper method to check if account is locked
    public bool IsLocked()
    {
        return LockedUntil.HasValue && LockedUntil.Value > DateTime.UtcNow;
    }
}
