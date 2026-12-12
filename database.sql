IF DB_ID(N'MaintenanceDB') IS NULL
BEGIN
    CREATE DATABASE MaintenanceDB;
END;
GO

USE MaintenanceDB;
GO

IF OBJECT_ID(N'dbo.Departments', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.Departments (
        Id INT IDENTITY(1,1) PRIMARY KEY,
        Name NVARCHAR(100) NOT NULL UNIQUE,
        IsActive BIT NOT NULL CONSTRAINT DF_Departments_IsActive DEFAULT (1)
    );
END;
GO

IF COL_LENGTH(N'dbo.Departments', N'IsActive') IS NULL
BEGIN
    ALTER TABLE dbo.Departments
    ADD IsActive BIT NOT NULL
        CONSTRAINT DF_Departments_IsActive DEFAULT (1) WITH VALUES;
END;
GO

INSERT INTO dbo.Departments (Name)
SELECT sample.Name
FROM (VALUES
    (N'Emergency'),
    (N'Cardiology'),
    (N'Pharmacy'),
    (N'Laboratory'),
    (N'Radiology'),
    (N'IT'),
    (N'HR'),
    (N'Facilities')
) AS sample(Name)
WHERE NOT EXISTS (
    SELECT 1
    FROM dbo.Departments AS department
    WHERE department.Name = sample.Name
);
GO

IF OBJECT_ID(N'dbo.Users', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.Users (
        Id INT IDENTITY(1,1) PRIMARY KEY,
        Username NVARCHAR(64) NOT NULL UNIQUE,
        FullName NVARCHAR(150) NOT NULL,
        PasswordHash NVARCHAR(255) NOT NULL,
        Role NVARCHAR(20) NOT NULL
            CONSTRAINT CK_Users_Role CHECK (Role IN (N'Admin', N'Employee')),
        DepartmentId INT NULL
            CONSTRAINT FK_Users_Department REFERENCES dbo.Departments(Id),
        IsActive BIT NOT NULL CONSTRAINT DF_Users_IsActive DEFAULT (1),
        CreatedAt DATETIME2 NOT NULL CONSTRAINT DF_Users_CreatedAt DEFAULT SYSUTCDATETIME(),
        CONSTRAINT CK_Users_RoleDepartment CHECK (
            (Role = N'Admin' AND DepartmentId IS NULL)
            OR (Role = N'Employee' AND DepartmentId IS NOT NULL)
        )
    );
END;
GO

IF OBJECT_ID(N'dbo.UserSessions', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.UserSessions (
        SessionHash VARBINARY(32) NOT NULL PRIMARY KEY,
        UserId INT NOT NULL
            CONSTRAINT FK_UserSessions_User REFERENCES dbo.Users(Id) ON DELETE CASCADE,
        CreatedAt DATETIME2 NOT NULL CONSTRAINT DF_UserSessions_CreatedAt DEFAULT SYSUTCDATETIME(),
        ExpiresAt DATETIME2 NOT NULL
    );
END;
GO

IF NOT EXISTS (
    SELECT 1
    FROM sys.indexes
    WHERE name = N'IX_UserSessions_ExpiresAt'
      AND object_id = OBJECT_ID(N'dbo.UserSessions')
)
BEGIN
    CREATE INDEX IX_UserSessions_ExpiresAt ON dbo.UserSessions(ExpiresAt);
END;
GO

IF OBJECT_ID(N'dbo.MaintenanceRecords', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.MaintenanceRecords (
        Id INT IDENTITY(1,1) PRIMARY KEY,
        Department NVARCHAR(100) NOT NULL,
        MaintenanceType NVARCHAR(50) NOT NULL,
        FromDate DATE NOT NULL,
        ToDate DATE NOT NULL,
        Description NVARCHAR(MAX) NOT NULL,
        Status NVARCHAR(20) NOT NULL
            CONSTRAINT CK_MaintenanceRecords_Status CHECK (Status IN ('Pending', 'Completed')),
        CreatedAt DATETIME2 NOT NULL CONSTRAINT DF_MaintenanceRecords_CreatedAt DEFAULT SYSUTCDATETIME()
    );
END;
GO

IF COL_LENGTH(N'dbo.MaintenanceRecords', N'CreatedByUserId') IS NULL
BEGIN
    ALTER TABLE dbo.MaintenanceRecords ADD CreatedByUserId INT NULL;
END;
GO

IF COL_LENGTH(N'dbo.MaintenanceRecords', N'Remarks') IS NULL
BEGIN
    ALTER TABLE dbo.MaintenanceRecords ADD Remarks NVARCHAR(1000) NULL;
END;
GO

IF NOT EXISTS (
    SELECT 1
    FROM sys.foreign_keys
    WHERE name = N'FK_MaintenanceRecords_CreatedByUser'
      AND parent_object_id = OBJECT_ID(N'dbo.MaintenanceRecords')
)
BEGIN
    ALTER TABLE dbo.MaintenanceRecords
    ADD CONSTRAINT FK_MaintenanceRecords_CreatedByUser
        FOREIGN KEY (CreatedByUserId) REFERENCES dbo.Users(Id);
END;
GO

INSERT INTO dbo.Departments (Name)
SELECT DISTINCT record.Department
FROM dbo.MaintenanceRecords AS record
WHERE NOT EXISTS (
    SELECT 1
    FROM dbo.Departments AS department
    WHERE department.Name = record.Department
);
GO

IF NOT EXISTS (
    SELECT 1
    FROM sys.foreign_keys
    WHERE name = N'FK_MaintenanceRecords_Department'
      AND parent_object_id = OBJECT_ID(N'dbo.MaintenanceRecords')
)
BEGIN
    ALTER TABLE dbo.MaintenanceRecords
    ADD CONSTRAINT FK_MaintenanceRecords_Department
        FOREIGN KEY (Department) REFERENCES dbo.Departments(Name);
END;
GO

IF OBJECT_ID(N'dbo.MaintenanceFiles', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.MaintenanceFiles (
        Id INT IDENTITY(1,1) PRIMARY KEY,
        MaintenanceId INT NOT NULL
            CONSTRAINT FK_MaintenanceFiles_Record REFERENCES dbo.MaintenanceRecords(Id) ON DELETE CASCADE,
        FileName NVARCHAR(255) NOT NULL,
        MimeType NVARCHAR(255) NULL,
        FileData VARBINARY(MAX) NOT NULL
    );
END;
GO

IF NOT EXISTS (
    SELECT 1
    FROM dbo.MaintenanceRecords
    WHERE Department = N'IT'
      AND Description = N'Sample: Computer lab workstation needs repair.'
)
BEGIN
    INSERT INTO dbo.MaintenanceRecords
        (Department, MaintenanceType, FromDate, ToDate, Description, Status)
    VALUES
        (N'IT', N'BreakDown', '2026-12-01', '2026-12-03',
         N'Sample: Computer lab workstation needs repair.', N'Pending');
END;
GO

IF NOT EXISTS (
    SELECT 1
    FROM dbo.MaintenanceRecords
    WHERE Department = N'HR'
      AND Description = N'Sample: Replace the air conditioner filter.'
)
BEGIN
    INSERT INTO dbo.MaintenanceRecords
        (Department, MaintenanceType, FromDate, ToDate, Description, Status)
    VALUES
        (N'HR', N'Preventive', '2026-12-02', '2026-12-02',
         N'Sample: Replace the air conditioner filter.', N'Completed');
END;
GO

IF NOT EXISTS (
    SELECT 1
    FROM dbo.MaintenanceRecords
    WHERE Department = N'Facilities'
      AND Description = N'Sample: Inspect the water supply pump.'
)
BEGIN
    INSERT INTO dbo.MaintenanceRecords
        (Department, MaintenanceType, FromDate, ToDate, Description, Status)
    VALUES
        (N'Facilities', N'Preventive', '2026-12-04', '2026-12-05',
         N'Sample: Inspect the water supply pump.', N'Pending');
END;
GO
