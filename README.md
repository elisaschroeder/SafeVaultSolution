# SafeVault Solution

A secure ASP.NET Core Razor Pages application demonstrating enterprise-grade authentication, authorization, and security best practices aligned with OWASP Top 10 standards.

## 🔐 Security Features

- **Strong Password Requirements**: Enforces complexity, length, and character diversity
- **Account Lockout Protection**: Prevents brute-force attacks with progressive lockout
- **Role-Based Access Control (RBAC)**: Admin and User roles with proper authorization
- **Secure Password Storage**: Uses BCrypt hashing with salt
- **Session Management**: Secure cookie-based authentication
- **SQL Injection Prevention**: Entity Framework Core with parameterized queries
- **XSS Protection**: Built-in Razor Pages encoding
- **CSRF Protection**: AntiForgery tokens on all forms
- **Security Headers**: X-Frame-Options, X-Content-Type-Options, CSP
- **Rate Limiting**: Protection against abuse and DoS attacks
- **Audit Logging**: Tracks security-relevant events

## 📁 Project Structure

```
SafeVaultSolution/
├── SafeVaultApp/              # Main web application
│   ├── Models/                # Data models and DbContext
│   ├── Pages/                 # Razor Pages (UI)
│   ├── Services/              # Business logic services
│   ├── Migrations/            # EF Core database migrations
│   └── wwwroot/               # Static files (CSS, JS)
├── SafeVaultApp.Tests/        # Unit and integration tests
│   ├── ValidationTests.cs     # Input validation tests
│   └── UnitTest1.cs          # Additional test cases
└── README.md                  # This file
```

## 🚀 Getting Started

### Prerequisites

- [.NET 9.0 SDK](https://dotnet.microsoft.com/download/dotnet/9.0)
- SQLite (included with .NET)
- A code editor (Visual Studio, VS Code, or Rider)

### Installation

1. **Clone the repository**
   ```bash
   git clone <repository-url>
   cd SafeVaultSolution
   ```

2. **Restore dependencies**
   ```bash
   cd SafeVaultApp
   dotnet restore
   ```

3. **Apply database migrations**
   ```bash
   dotnet ef database update
   ```

4. **Run the application**
   ```bash
   dotnet run
   ```

5. **Access the application**
   - Open your browser to: `https://localhost:7001` (or the URL shown in terminal)

### Default Test Accounts

After seeding, you can log in with:

**Admin Account:**
- Username: `admin`
- Password: `Admin@123`

**Regular User Account:**
- Username: `user`
- Password: `User@123`

> ⚠️ **Important**: Change these default passwords in production!

## 🧪 Running Tests

Navigate to the test project and run:

```bash
cd SafeVaultApp.Tests
dotnet test
```

For detailed test output:
```bash
dotnet test --verbosity normal
```

For code coverage:
```bash
dotnet test /p:CollectCoverage=true /p:CoverletOutputFormat=opencover
```

## 🛠️ Development

### Configuration

Application settings are in `appsettings.json` and `appsettings.Development.json`:

```json
{
  "Logging": {
    "LogLevel": {
      "Default": "Information"
    }
  },
  "ConnectionStrings": {
    "DefaultConnection": "Data Source=safevault.db"
  }
}
```

### Database Migrations

Create a new migration:
```bash
dotnet ef migrations add <MigrationName>
```

Apply migrations:
```bash
dotnet ef database update
```

Rollback migration:
```bash
dotnet ef database update <PreviousMigrationName>
```

## 📋 Key Features

### Authentication & Authorization
- Cookie-based authentication with secure defaults
- Role-based authorization (Admin, User)
- Session timeout and sliding expiration
- Secure logout with session cleanup

### User Management (Admin)
- View all users
- Create new users with role assignment
- Edit user details and roles
- Activate/deactivate user accounts
- Delete users (with confirmation)

### Password Security
- Minimum 8 characters
- Requires uppercase, lowercase, number, and special character
- BCrypt hashing (work factor: 12)
- Password change functionality

### Account Protection
- Failed login attempt tracking
- Progressive account lockout (5 failed attempts = 15 min lockout)
- Lockout expiration with automatic unlock
- Account status monitoring

### Security Headers
- `X-Frame-Options: DENY`
- `X-Content-Type-Options: nosniff`
- `Content-Security-Policy`
- `Referrer-Policy: strict-origin-when-cross-origin`

## 📖 Documentation

- [Security Details](SafeVaultApp/SECURITY.md)
- [OWASP Compliance](SafeVaultApp/OWASP_COMPLIANCE.md)
- [OWASP Summary](SafeVaultApp/OWASP_SUMMARY.md)
- [Test Documentation](SafeVaultApp.Tests/README_TESTS.md)

## 🔒 OWASP Top 10 Compliance

This application addresses the OWASP Top 10 security risks:

1. ✅ **Broken Access Control** - RBAC with authorize filters
2. ✅ **Cryptographic Failures** - BCrypt password hashing
3. ✅ **Injection** - EF Core parameterized queries
4. ✅ **Insecure Design** - Security-first architecture
5. ✅ **Security Misconfiguration** - Secure headers and settings
6. ✅ **Vulnerable Components** - Regular updates and patches
7. ✅ **Authentication Failures** - Strong auth with lockout
8. ✅ **Data Integrity Failures** - Input validation and CSRF tokens
9. ✅ **Logging Failures** - Comprehensive audit logging
10. ✅ **SSRF** - No external requests from user input

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

## 📝 License

This project is for educational purposes. Modify and use as needed for learning and development.

## ⚠️ Security Considerations

- **Production Deployment**: 
  - Change all default passwords
  - Use environment variables for sensitive data
  - Enable HTTPS everywhere
  - Configure proper CORS policies
  - Set up proper database backups
  - Implement monitoring and alerting
  
- **Database**:
  - Use a production-grade database (PostgreSQL, SQL Server)
  - Implement proper backup strategies
  - Secure connection strings

- **Secrets Management**:
  - Never commit secrets to source control
  - Use Azure Key Vault, AWS Secrets Manager, or similar
  - Rotate credentials regularly

## 📧 Contact

For questions or issues, please open a GitHub issue.

## 🙏 Acknowledgments

- Built with ASP.NET Core 9.0
- Security best practices from OWASP
- Entity Framework Core for data access
- BCrypt.Net for password hashing
