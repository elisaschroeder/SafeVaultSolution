# SafeVaultApp - Secure Authentication with SQL Database

A secure ASP.NET Core Razor Pages application with SQL Server database integration for user authentication.

## Features

- ✅ SQL Server database integration using Entity Framework Core
- ✅ Secure password hashing using SHA256
- ✅ Input validation (letters, digits, @, #, $)
- ✅ Parameterized SQL queries to prevent SQL injection
- ✅ User model with email, username, and password hash
- ✅ Database seeding with test accounts

## Database Setup

### Connection String
The application uses SQL Server Express with the following connection string:
```
Server=localhost\\SQLEXPRESS;Database=SafeVaultDb;Trusted_Connection=True;TrustServerCertificate=True;MultipleActiveResultSets=true
```

### Database Schema
The `Users` table includes:
- `Id` (int, Primary Key, Identity)
- `Username` (nvarchar(50), Required, Unique)
- `PasswordHash` (nvarchar(256), Required)
- `Email` (nvarchar(100), Required, Indexed)
- `CreatedAt` (datetime2, Required)
- `LastLoginAt` (datetime2, Nullable)

## Test Accounts

The database is automatically seeded with test accounts on first run:

| Username  | Password   |
|-----------|------------|
| testuser  | Test123$   |
| admin     | Admin123$  |

## Running the Application

1. **Build the project:**
   ```bash
   dotnet build
   ```

2. **Run the application:**
   ```bash
   dotnet run
   ```

3. **Access the application:**
   Open your browser and navigate to: `http://localhost:5246`

4. **Login:**
   - Enter username: `testuser`
   - Enter password: `Test123$`
   - Click Login

## Database Migrations

### Create a new migration:
```bash
dotnet ef migrations add MigrationName
```

### Apply migrations to database:
```bash
dotnet ef database update
```

### Remove last migration:
```bash
dotnet ef migrations remove
```

## Project Structure

```
SafeVaultApp/
├── Models/
│   ├── User.cs                    # User entity model
│   ├── ApplicationDbContext.cs   # EF Core database context
│   └── DatabaseSeeder.cs         # Database seeding logic
├── Pages/
│   ├── Index.cshtml              # Login page view
│   ├── Index.cshtml.cs           # Login page model
│   └── ValidationHelpers.cs      # Input validation & authentication
├── appsettings.json              # Configuration with connection string
├── Program.cs                    # Application entry point
└── Migrations/                   # EF Core migrations
```

## Security Features

1. **Password Hashing:** All passwords are hashed using BCrypt before storage
2. **Parameterized Queries:** Prevents SQL injection attacks
3. **Input Validation:** Only allows alphanumeric characters plus @, #, $
4. **Secure Connection:** Uses trusted connection with encrypted communication

## Technologies Used

- ASP.NET Core 9.0 (Razor Pages)
- Entity Framework Core 9.0
- SQL Server Express
- Microsoft.Data.SqlClient
- Bootstrap 5 (UI Framework)

## Notes

- The application orifinally used SHA256 for hashing. Later upgraded to use bcrypt for stronger security.
- Make sure SQL Server Express is installed and running on your machine.
- The connection string can be modified in `appsettings.json` to use a different SQL Server instance.

## Troubleshooting

### SQL Server Connection Issues
If you encounter connection errors:
1. Verify SQL Server Express is installed and running
2. Check the instance name (should be `localhost\\SQLEXPRESS`)
3. Ensure SQL Server Browser service is running
4. Verify Windows Authentication is enabled

### Database Not Created
Run the following command to manually create the database:
```bash
dotnet ef database update
```
