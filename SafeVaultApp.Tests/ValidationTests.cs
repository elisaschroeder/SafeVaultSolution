using Xunit;
using SafeVaultApp.Models;
using SafeVaultApp.Services.Authentication;
using SafeVaultApp.Services.Security;
using SafeVaultApp.Services.Validation;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace SafeVaultApp.Tests;

/// <summary>
/// Unit tests for input validation service.
/// Tests security validation against various attack vectors.
/// OWASP A03:2021 - Injection: Validates injection attack prevention.
/// </summary>
public class InputValidationTests
{
    private readonly IInputValidator _validator;

    public InputValidationTests()
    {
        _validator = new InputValidator();
    }

    [Fact]
    public void ValidateUsername_ValidUsername_ReturnsSuccess()
    {
        // Arrange
        string validInput = "testuser123";

        // Act
        var (isValid, error) = _validator.ValidateUsername(validInput);

        // Assert
        Assert.True(isValid);
        Assert.Null(error);
    }

    [Fact]
    public void ValidateUsername_ValidUsernameWithSpecialChars_ReturnsSuccess()
    {
        // Arrange
        string validInput = "user@#$123";

        // Act
        var (isValid, error) = _validator.ValidateUsername(validInput);

        // Assert
        Assert.True(isValid);
        Assert.Null(error);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(null)]
    public void ValidateUsername_EmptyOrNull_ReturnsError(string input)
    {
        // Act
        var (isValid, error) = _validator.ValidateUsername(input);

        // Assert
        Assert.False(isValid);
        Assert.NotNull(error);
    }

    [Fact]
    public void ValidateUsername_TooShort_ReturnsError()
    {
        // Arrange
        string shortInput = "ab";

        // Act
        var (isValid, error) = _validator.ValidateUsername(shortInput);

        // Assert
        Assert.False(isValid);
        Assert.Contains("3", error);
    }

    [Fact]
    public void ValidateUsername_TooLong_ReturnsError()
    {
        // Arrange
        string longInput = new string('a', 101);

        // Act
        var (isValid, error) = _validator.ValidateUsername(longInput);

        // Assert
        Assert.False(isValid);
        Assert.Contains("50", error);
    }

    [Theory]
    [InlineData("admin' OR '1'='1")]
    [InlineData("'; DROP TABLE Users; --")]
    [InlineData("admin'--")]
    [InlineData("1' UNION SELECT * FROM Users--")]
    public void ValidateUsername_SQLInjectionAttempts_ReturnsError(string maliciousInput)
    {
        // Act
        var (isValid, error) = _validator.ValidateUsername(maliciousInput);

        // Assert
        Assert.False(isValid);
        Assert.NotNull(error);
    }

    [Theory]
    [InlineData("<script>alert('xss')</script>")]
    [InlineData("<img src=x onerror='alert(1)'>")]
    [InlineData("javascript:alert(1)")]
    [InlineData("<svg onload=alert(1)>")]
    public void ValidateUsername_XSSAttempts_ReturnsError(string xssInput)
    {
        // Act
        var (isValid, error) = _validator.ValidateUsername(xssInput);

        // Assert
        Assert.False(isValid);
        Assert.NotNull(error);
    }

    [Theory]
    [InlineData("user;rm -rf /")]
    [InlineData("user & del *.*")]
    [InlineData("user | whoami")]
    [InlineData("user`whoami`")]
    public void ValidateUsername_CommandInjectionAttempts_ReturnsError(string commandInput)
    {
        // Act
        var (isValid, error) = _validator.ValidateUsername(commandInput);

        // Assert
        Assert.False(isValid);
        Assert.NotNull(error);
    }

    [Theory]
    [InlineData("admin' OR '1'='1", "adminOR11")]
    [InlineData("<script>alert('xss')</script>", "scriptalertxssscript")]
    [InlineData("user;rm -rf /", "userrmrf")]
    [InlineData("test@user#123$", "test@user#123$")] // @#$ are allowed characters
    public void SanitizeInput_RemovesDangerousCharacters(string input, string expected)
    {
        // Act
        string result = _validator.SanitizeInput(input);

        // Assert
        Assert.Equal(expected, result);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(null)]
    public void SanitizeInput_EmptyOrNull_ReturnsEmpty(string input)
    {
        // Act
        string result = _validator.SanitizeInput(input);

        // Assert
        Assert.Equal(string.Empty, result);
    }

    [Fact]
    public void ValidatePassword_ValidPassword_ReturnsSuccess()
    {
        // Arrange
        string validPassword = "SecurePass123$";

        // Act
        var (isValid, error) = _validator.ValidatePassword(validPassword);

        // Assert
        Assert.True(isValid);
        Assert.Null(error);
    }

    [Fact]
    public void ValidatePassword_TooShort_ReturnsError()
    {
        // Arrange
        string shortPassword = "ab";

        // Act
        var (isValid, error) = _validator.ValidatePassword(shortPassword);

        // Assert
        Assert.False(isValid);
        Assert.Contains("3", error);
    }
}

/// <summary>
/// Unit tests for password hashing service.
/// OWASP A02:2021 - Cryptographic Failures: Tests secure password hashing with BCrypt.
/// </summary>
public class PasswordHasherTests
{
    private readonly IPasswordHasher _hasher;

    public PasswordHasherTests()
    {
        _hasher = new BCryptPasswordHasher();
    }

    [Fact]
    public void HashPassword_ValidPassword_ReturnsNonEmptyHash()
    {
        // Arrange
        string password = "Test123$";

        // Act
        string hash = _hasher.HashPassword(password);

        // Assert
        Assert.NotNull(hash);
        Assert.NotEmpty(hash);
        Assert.StartsWith("$2", hash); // BCrypt hashes start with $2a$, $2b$, or $2y$
    }

    [Fact]
    public void HashPassword_SamePassword_ReturnsDifferentHashes()
    {
        // Arrange
        string password = "Test123$";

        // Act
        string hash1 = _hasher.HashPassword(password);
        string hash2 = _hasher.HashPassword(password);

        // Assert
        // BCrypt generates unique salt each time, so hashes are different
        Assert.NotEqual(hash1, hash2);
    }

    [Fact]
    public void HashPassword_DifferentPasswords_ReturnsDifferentHashes()
    {
        // Arrange
        string password1 = "Test123$";
        string password2 = "Different456#";

        // Act
        string hash1 = _hasher.HashPassword(password1);
        string hash2 = _hasher.HashPassword(password2);

        // Assert
        Assert.NotEqual(hash1, hash2);
    }

    [Fact]
    public void VerifyPassword_CorrectPassword_ReturnsTrue()
    {
        // Arrange
        string password = "Test123$";
        string hash = _hasher.HashPassword(password);

        // Act
        bool result = _hasher.VerifyPassword(password, hash);

        // Assert
        Assert.True(result);
    }

    [Fact]
    public void VerifyPassword_IncorrectPassword_ReturnsFalse()
    {
        // Arrange
        string password = "Test123$";
        string wrongPassword = "Wrong456#";
        string hash = _hasher.HashPassword(password);

        // Act
        bool result = _hasher.VerifyPassword(wrongPassword, hash);

        // Assert
        Assert.False(result);
    }
}

/// <summary>
/// Integration tests for authentication service with database.
/// OWASP A07:2021 - Identification and Authentication Failures: Tests secure authentication.
/// OWASP A04:2021 - Insecure Design: Tests account lockout mechanism.
/// </summary>
public class AuthenticationServiceTests
{
    private ApplicationDbContext GetInMemoryDbContext()
    {
        var options = new DbContextOptionsBuilder<ApplicationDbContext>()
            .UseInMemoryDatabase(databaseName: Guid.NewGuid().ToString())
            .Options;

        return new ApplicationDbContext(options);
    }

    private IAuthenticationService GetAuthenticationService(ApplicationDbContext context)
    {
        var passwordHasher = new BCryptPasswordHasher();
        var logger = new TestLogger<AuthenticationService>();
        return new AuthenticationService(context, passwordHasher, logger);
    }

    [Fact]
    public async Task AuthenticateAsync_ValidCredentials_ReturnsSuccess()
    {
        // Arrange
        using var context = GetInMemoryDbContext();
        var passwordHasher = new BCryptPasswordHasher();
        var user = new User
        {
            Username = "testuser",
            Email = "test@example.com",
            PasswordHash = passwordHasher.HashPassword("Test123$"),
            CreatedAt = DateTime.UtcNow,
            IsActive = true,
            FailedLoginAttempts = 0,
            LockedUntil = null
        };
        context.Users.Add(user);
        await context.SaveChangesAsync();

        var authService = GetAuthenticationService(context);

        // Act
        var (isSuccess, message, authenticatedUser) = await authService.AuthenticateAsync("testuser", "Test123$", "127.0.0.1");

        // Assert
        Assert.True(isSuccess);
        Assert.NotNull(authenticatedUser);
        Assert.Equal("testuser", authenticatedUser.Username);
    }

    [Fact]
    public async Task AuthenticateAsync_InvalidPassword_ReturnsFailure()
    {
        // Arrange
        using var context = GetInMemoryDbContext();
        var passwordHasher = new BCryptPasswordHasher();
        var user = new User
        {
            Username = "testuser",
            Email = "test@example.com",
            PasswordHash = passwordHasher.HashPassword("Test123$"),
            CreatedAt = DateTime.UtcNow,
            FailedLoginAttempts = 0,
            LockedUntil = null
        };
        context.Users.Add(user);
        await context.SaveChangesAsync();

        var authService = GetAuthenticationService(context);

        // Act
        var (isSuccess, message, authenticatedUser) = await authService.AuthenticateAsync("testuser", "WrongPassword", "127.0.0.1");

        // Assert
        Assert.False(isSuccess);
        Assert.Null(authenticatedUser);
    }

    [Fact]
    public async Task AuthenticateAsync_NonExistentUser_ReturnsFailure()
    {
        // Arrange
        using var context = GetInMemoryDbContext();
        var authService = GetAuthenticationService(context);

        // Act
        var (isSuccess, message, authenticatedUser) = await authService.AuthenticateAsync("nonexistent", "Test123$", "127.0.0.1");

        // Assert
        Assert.False(isSuccess);
        Assert.Null(authenticatedUser);
    }

    [Fact]
    public async Task AuthenticateAsync_UpdatesLastLoginTimestamp()
    {
        // Arrange
        using var context = GetInMemoryDbContext();
        var passwordHasher = new BCryptPasswordHasher();
        var user = new User
        {
            Username = "testuser",
            Email = "test@example.com",
            PasswordHash = passwordHasher.HashPassword("Test123$"),
            CreatedAt = DateTime.UtcNow,
            FailedLoginAttempts = 0,
            LockedUntil = null,
            LastLoginAt = null
        };
        context.Users.Add(user);
        await context.SaveChangesAsync();

        var authService = GetAuthenticationService(context);

        // Act
        var (isSuccess, message, authenticatedUser) = await authService.AuthenticateAsync("testuser", "Test123$", "127.0.0.1");

        // Assert
        Assert.True(isSuccess);
        var updatedUser = await context.Users.FirstOrDefaultAsync(u => u.Username == "testuser");
        Assert.NotNull(updatedUser?.LastLoginAt);
    }

    [Fact]
    public async Task AuthenticateAsync_LockedAccount_ReturnsFailure()
    {
        // Arrange
        using var context = GetInMemoryDbContext();
        var passwordHasher = new BCryptPasswordHasher();
        var user = new User
        {
            Username = "lockeduser",
            Email = "locked@example.com",
            PasswordHash = passwordHasher.HashPassword("Test123$"),
            CreatedAt = DateTime.UtcNow,
            FailedLoginAttempts = 5,
            LockedUntil = DateTime.UtcNow.AddMinutes(15) // Locked for 15 minutes
        };
        context.Users.Add(user);
        await context.SaveChangesAsync();

        var authService = GetAuthenticationService(context);

        // Act
        var (isSuccess, message, authenticatedUser) = await authService.AuthenticateAsync("lockeduser", "Test123$", "127.0.0.1");

        // Assert
        Assert.False(isSuccess);
        Assert.Contains("locked", message.ToLower());
        Assert.Null(authenticatedUser);
    }

    [Fact]
    public async Task AuthenticateAsync_FailedAttempts_IncrementsCounter()
    {
        // Arrange
        using var context = GetInMemoryDbContext();
        var passwordHasher = new BCryptPasswordHasher();
        var user = new User
        {
            Username = "testuser",
            Email = "test@example.com",
            PasswordHash = passwordHasher.HashPassword("Test123$"),
            CreatedAt = DateTime.UtcNow,
            FailedLoginAttempts = 0,
            LockedUntil = null
        };
        context.Users.Add(user);
        await context.SaveChangesAsync();

        var authService = GetAuthenticationService(context);

        // Act - Attempt login with wrong password
        var (isSuccess, message, authenticatedUser) = await authService.AuthenticateAsync("testuser", "WrongPassword", "127.0.0.1");

        // Assert
        Assert.False(isSuccess);
        var updatedUser = await context.Users.FirstOrDefaultAsync(u => u.Username == "testuser");
        Assert.Equal(1, updatedUser?.FailedLoginAttempts);
    }

    [Fact]
    public async Task AuthenticateAsync_FiveFailedAttempts_LocksAccount()
    {
        // Arrange
        using var context = GetInMemoryDbContext();
        var passwordHasher = new BCryptPasswordHasher();
        var user = new User
        {
            Username = "testuser",
            Email = "test@example.com",
            PasswordHash = passwordHasher.HashPassword("Test123$"),
            CreatedAt = DateTime.UtcNow,
            FailedLoginAttempts = 4, // One away from lockout
            LockedUntil = null
        };
        context.Users.Add(user);
        await context.SaveChangesAsync();

        var authService = GetAuthenticationService(context);

        // Act - Attempt login with wrong password (5th failure)
        var (isSuccess, message, authenticatedUser) = await authService.AuthenticateAsync("testuser", "WrongPassword", "127.0.0.1");

        // Assert
        Assert.False(isSuccess);
        var updatedUser = await context.Users.FirstOrDefaultAsync(u => u.Username == "testuser");
        Assert.Equal(5, updatedUser?.FailedLoginAttempts);
        Assert.NotNull(updatedUser?.LockedUntil);
        Assert.True(updatedUser?.LockedUntil > DateTime.UtcNow);
    }

    [Fact]
    public async Task AuthenticateAsync_SuccessfulLogin_ResetsFailedAttempts()
    {
        // Arrange
        using var context = GetInMemoryDbContext();
        var passwordHasher = new BCryptPasswordHasher();
        var user = new User
        {
            Username = "testuser",
            Email = "test@example.com",
            PasswordHash = passwordHasher.HashPassword("Test123$"),
            CreatedAt = DateTime.UtcNow,
            FailedLoginAttempts = 3,
            LockedUntil = null
        };
        context.Users.Add(user);
        await context.SaveChangesAsync();

        var authService = GetAuthenticationService(context);

        // Act - Successful login
        var (isSuccess, message, authenticatedUser) = await authService.AuthenticateAsync("testuser", "Test123$", "127.0.0.1");

        // Assert
        Assert.True(isSuccess);
        var updatedUser = await context.Users.FirstOrDefaultAsync(u => u.Username == "testuser");
        Assert.Equal(0, updatedUser?.FailedLoginAttempts);
        Assert.Null(updatedUser?.LockedUntil);
    }
}

/// <summary>
/// Simple test logger implementation for unit tests.
/// Implements ILogger interface but doesn't perform any logging.
/// </summary>
/// <typeparam name="T">The type being logged.</typeparam>
internal class TestLogger<T> : ILogger<T>
{
    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
    
    public bool IsEnabled(LogLevel logLevel) => false;
    
    public void Log<TState>(
        LogLevel logLevel, 
        EventId eventId, 
        TState state, 
        Exception? exception, 
        Func<TState, Exception?, string> formatter)
    {
        // No-op for tests
    }
}
