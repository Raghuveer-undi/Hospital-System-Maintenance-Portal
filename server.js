require("dotenv").config();

const express = require("express");
const multer = require("multer");
const sql = require("mssql");
const path = require("node:path");
const {
  createSessionToken,
  getCookie,
  hashPassword,
  hashSessionToken,
  verifyPassword
} = require("./auth");
const { createWorkbook } = require("./xlsx");

const app = express();
const sessionCookie = "maintenance_session";
const sessionLifetimeMs = 8 * 60 * 60 * 1000;
const secureCookies = process.env.NODE_ENV === "production";
const loginAttempts = new Map();
const sqlPortValue = process.env.SQL_PORT && process.env.SQL_PORT.trim();
const sqlPort = sqlPortValue ? Number(sqlPortValue) : undefined;
if (sqlPortValue && (!Number.isInteger(sqlPort) || sqlPort < 1 || sqlPort > 65535)) {
  throw new Error("SQL_PORT must be a valid TCP port number.");
}

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 10 * 1024 * 1024, files: 5 }
});

const dbConfig = {
  server: process.env.SQL_SERVER || "localhost",
  database: process.env.SQL_DATABASE || "MaintenanceDB",
  user: process.env.SQL_USER || undefined,
  password: process.env.SQL_PASSWORD || undefined,
  ...(sqlPort ? { port: sqlPort } : {}),
  options: {
    ...(process.env.SQL_INSTANCE && !sqlPort ? { instanceName: process.env.SQL_INSTANCE } : {}),
    encrypt: process.env.SQL_ENCRYPT === "true" || process.env.NODE_ENV === "production",
    trustServerCertificate: process.env.SQL_TRUST_CERT === "true"
      || (process.env.NODE_ENV !== "production" && process.env.SQL_TRUST_CERT !== "false")
  }
};








app.disable("x-powered-by");
app.use((_request, response, next) => {
  response.set({
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer"
  });
  next();
});
app.use(express.json({ limit: "10kb" }));
app.use((request, _response, next) => {
  if (!request.body) {
    request.body = {};
  }
  next();
});
app.use("/api", (request, response, next) => {
  if (["GET", "HEAD", "OPTIONS"].includes(request.method)) {
    return next();
  }

  const origin = request.get("origin");
  if (origin) {
    try {
      if (new URL(origin).host !== request.get("host")) {
        return response.status(403).json({ error: "Cross-origin requests are not allowed." });
      }
    } catch {
      return response.status(403).json({ error: "Invalid request origin." });
    }
  }
  next();
});

function publicUser(user) {
  return {
    id: user.id,
    username: user.username,
    fullName: user.fullName,
    role: user.role,
    departmentId: user.departmentId,
    department: user.department
  };
}

function setSessionCookie(response, token) {
  response.cookie(sessionCookie, token, {
    httpOnly: true,
    secure: secureCookies,
    sameSite: "strict",
    path: "/",
    maxAge: sessionLifetimeMs
  });
}

function clearSessionCookie(response) {
  response.clearCookie(sessionCookie, {
    httpOnly: true,
    secure: secureCookies,
    sameSite: "strict",
    path: "/"
  });
}

function requireAuth(request, response, next) {
  const token = getCookie(request, sessionCookie);
  if (!token || !/^[A-Za-z0-9_-]{43}$/.test(token)) {
    clearSessionCookie(response);
    return response.status(401).json({ error: "Sign in to continue." });
  }

  sql.connect(dbConfig)
    .then((pool) => pool.request()
      .input("sessionHash", sql.VarBinary(32), hashSessionToken(token))
      .query(`
        SELECT TOP (1)
               u.Id AS id, u.Username AS username, u.FullName AS fullName,
               u.Role AS role, u.DepartmentId AS departmentId, d.Name AS department
        FROM dbo.UserSessions AS s
        INNER JOIN dbo.Users AS u ON u.Id = s.UserId
        LEFT JOIN dbo.Departments AS d ON d.Id = u.DepartmentId
        WHERE s.SessionHash = @sessionHash
          AND s.ExpiresAt > SYSUTCDATETIME()
          AND u.IsActive = 1
          AND (u.Role = N'Admin' OR d.IsActive = 1)
      `))
    .then((result) => {
      if (!result.recordset.length) {
        clearSessionCookie(response);
        return response.status(401).json({ error: "Your session has expired. Sign in again." });
      }
      request.user = result.recordset[0];
      response.set("Cache-Control", "no-store");
      next();
    })
    .catch((error) => {
      console.error("Authentication check failed:", error);
      response.status(503).json({ error: "Authentication service is unavailable." });
    });
}

function requireAdmin(request, response, next) {
  if (request.user.role !== "Admin") {
    return response.status(403).json({ error: "Administrator access is required." });
  }
  next();
}

function limitLoginAttempts(request, response, next) {
  const now = Date.now();
  if (!loginAttempts.has(request.ip) && loginAttempts.size >= 5000) {
    loginAttempts.delete(loginAttempts.keys().next().value);
  }
  const attempts = (loginAttempts.get(request.ip) || []).filter((time) => now - time < 15 * 60 * 1000);
  if (attempts.length >= 15) {
    response.set("Retry-After", "900");
    return response.status(429).json({ error: "Too many sign-in attempts. Try again in 15 minutes." });
  }
  attempts.push(now);
  loginAttempts.set(request.ip, attempts);
  next();
}

function validUsername(username) {
  return typeof username === "string" && /^[a-zA-Z0-9._-]{3,64}$/.test(username);
}

function validPassword(password) {
  return typeof password === "string" && password.length >= 12 && password.length <= 128;
}

app.get("/api/health", async (_request, response) => {
  try {
    const pool = await sql.connect(dbConfig);
    await pool.request().query("SELECT 1 AS IsConnected");
    response.json({ status: "connected" });
  } catch (error) {
    console.error("Database health check failed:", error);
    response.status(503).json({
      status: "database-unavailable",
      hint: "Start SQL Server, run database.sql, and set the SQL connection values in the local .env file."
    });
  }
});

app.post("/api/auth/login", limitLoginAttempts, async (request, response) => {
  const username = typeof request.body.username === "string"
    ? request.body.username.trim().toLowerCase()
    : "";
  const password = request.body.password;

  if (!validUsername(username) || typeof password !== "string" || password.length > 128) {
    return response.status(400).json({ error: "Enter a valid username and password." });
  }

  try {
    const pool = await sql.connect(dbConfig);
    const result = await pool.request()
      .input("username", sql.NVarChar(64), username)
      .query(`
        SELECT TOP (1)
               u.Id AS id, u.Username AS username, u.FullName AS fullName,
               u.PasswordHash AS passwordHash, u.Role AS role,
               u.DepartmentId AS departmentId, d.Name AS department,
               u.IsActive AS isActive, d.IsActive AS departmentIsActive
        FROM dbo.Users AS u
        LEFT JOIN dbo.Departments AS d ON d.Id = u.DepartmentId
        WHERE u.Username = @username
      `);
    const user = result.recordset[0];
    const passwordMatches = user
      ? await verifyPassword(password, user.passwordHash)
      : await hashPassword("invalid-login-password");

    if (
      !user
      || !user.isActive
      || (user.role === "Employee" && !user.departmentIsActive)
      || !passwordMatches
    ) {
      return response.status(401).json({ error: "Invalid username or password." });
    }

    const token = createSessionToken();
    await pool.request()
      .input("sessionHash", sql.VarBinary(32), hashSessionToken(token))
      .input("userId", sql.Int, user.id)
      .input("expiresAt", sql.DateTime2, new Date(Date.now() + sessionLifetimeMs))
      .query(`
        DELETE FROM dbo.UserSessions WHERE ExpiresAt <= SYSUTCDATETIME();
        INSERT INTO dbo.UserSessions (SessionHash, UserId, ExpiresAt)
        VALUES (@sessionHash, @userId, @expiresAt);
      `);

    loginAttempts.delete(request.ip);
    setSessionCookie(response, token);
    response.json({ user: publicUser(user) });
  } catch (error) {
    console.error("Sign-in failed:", error);
    response.status(503).json({ error: "Could not sign in. Check the database connection." });
  }
});

app.get("/api/auth/session", requireAuth, (request, response) => {
  response.json({ user: publicUser(request.user) });
});

app.post("/api/auth/logout", requireAuth, async (request, response) => {
  try {
    const token = getCookie(request, sessionCookie);
    await (await sql.connect(dbConfig)).request()
      .input("sessionHash", sql.VarBinary(32), hashSessionToken(token))
      .query("DELETE FROM dbo.UserSessions WHERE SessionHash = @sessionHash");
    clearSessionCookie(response);
    response.status(204).end();
  } catch (error) {
    console.error("Sign-out failed:", error);
    response.status(503).json({ error: "Could not sign out. Please try again." });
  }
});

app.get("/api/departments", requireAuth, async (request, response) => {
  try {
    const pool = await sql.connect(dbConfig);
    const dbRequest = pool.request();
    let departmentFilter = "WHERE IsActive = 1";
    if (request.user.role === "Employee") {
      departmentFilter += " AND Id = @departmentId";
      dbRequest.input("departmentId", sql.Int, request.user.departmentId);
    }
    const result = await dbRequest.query(`
      SELECT Id AS id, Name AS name
      FROM dbo.Departments
      ${departmentFilter}
      ORDER BY Name
    `);
    response.json(result.recordset);
  } catch (error) {
    console.error("Could not load departments:", error);
    response.status(503).json({ error: "Could not load departments." });
  }
});

function validDateString(value) {
  return typeof value === "string"
    && /^\d{4}-\d{2}-\d{2}$/.test(value)
    && !Number.isNaN(Date.parse(`${value}T00:00:00Z`));
}

// Reads the records filters from the query string. Department, type and date
// filters are admin-only; employees always see only their own department.
function parseRecordFilters(request) {
  const isAdmin = request.user.role === "Admin";
  const queryText = (name) => (typeof request.query[name] === "string" ? request.query[name].trim() : "");
  const filters = {
    status: queryText("status"),
    department: isAdmin ? queryText("department") : "",
    type: isAdmin ? queryText("type") : "",
    fromDate: isAdmin ? queryText("fromDate") : "",
    toDate: isAdmin ? queryText("toDate") : ""
  };
  if (filters.status && !["Pending", "Completed"].includes(filters.status)) {
    return { error: "Choose a valid maintenance status." };
  }
  if (filters.type && !["BreakDown", "Preventive"].includes(filters.type)) {
    return { error: "Choose a valid maintenance type." };
  }
  if (filters.department.length > 100) {
    return { error: "Choose a valid department." };
  }
  if ((filters.fromDate && !validDateString(filters.fromDate)) || (filters.toDate && !validDateString(filters.toDate))) {
    return { error: "Enter valid filter dates." };
  }
  if (filters.fromDate && filters.toDate && filters.toDate < filters.fromDate) {
    return { error: "The filter's To date cannot be before its From date." };
  }
  return { filters };
}

// Loads the records matching the filters; with withFiles, each record also
// gets its attachments' ids and names.
async function findRecords(user, filters, { withFiles }) {
  const pool = await sql.connect(dbConfig);
  const conditions = [];
  const inputs = [];
  if (filters.status) {
    conditions.push("r.Status = @status");
    inputs.push(["status", sql.NVarChar(20), filters.status]);
  }
  if (filters.type) {
    conditions.push("r.MaintenanceType = @type");
    inputs.push(["type", sql.NVarChar(50), filters.type]);
  }
  if (user.role === "Employee") {
    conditions.push("r.Department = @userDepartment");
    inputs.push(["userDepartment", sql.NVarChar(100), user.department]);
  }
  if (filters.department) {
    conditions.push("r.Department = @department");
    inputs.push(["department", sql.NVarChar(100), filters.department]);
  }
  // A record matches when its maintenance period overlaps the chosen date range.
  if (filters.fromDate) {
    conditions.push("r.ToDate >= @fromDate");
    inputs.push(["fromDate", sql.Date, filters.fromDate]);
  }
  if (filters.toDate) {
    conditions.push("r.FromDate <= @toDate");
    inputs.push(["toDate", sql.Date, filters.toDate]);
  }
  const where = conditions.length ? `WHERE ${conditions.join(" AND ")}` : "";
  const withInputs = () => {
    const dbRequest = pool.request();
    for (const [name, kind, value] of inputs) {
      dbRequest.input(name, kind, value);
    }
    return dbRequest;
  };

  const result = await withInputs().query(`
    SELECT r.Id AS id, r.Department AS department, r.MaintenanceType AS type,
           CONVERT(varchar(10), r.FromDate, 23) AS fromDate,
           CONVERT(varchar(10), r.ToDate, 23) AS toDate,
           r.Description AS description, r.Status AS status,
           r.Remarks AS remarks, r.CreatedAt AS createdAt
    FROM dbo.MaintenanceRecords AS r
    ${where}
    ORDER BY r.CreatedAt DESC
  `);
  if (!withFiles) {
    return result.recordset;
  }
  const files = await withInputs().query(`
    SELECT f.Id AS id, f.MaintenanceId AS maintenanceId, f.FileName AS fileName
    FROM dbo.MaintenanceFiles AS f
    JOIN dbo.MaintenanceRecords AS r ON r.Id = f.MaintenanceId
    ${where}
    ORDER BY f.Id
  `);
  const filesByRecord = new Map();
  for (const file of files.recordset) {
    if (!filesByRecord.has(file.maintenanceId)) {
      filesByRecord.set(file.maintenanceId, []);
    }
    filesByRecord.get(file.maintenanceId).push({ id: file.id, fileName: file.fileName });
  }
  return result.recordset.map((record) => ({
    ...record,
    files: filesByRecord.get(record.id) || []
  }));
}

app.get("/api/maintenance", requireAuth, async (request, response) => {
  const isAdmin = request.user.role === "Admin";
  const { filters, error: filterError } = parseRecordFilters(request);
  if (filterError) {
    return response.status(400).json({ error: filterError });
  }

  try {
    const records = await findRecords(request.user, filters, { withFiles: isAdmin });
    // Remarks and attachments are admin-only.
    response.json(isAdmin ? records : records.map(({ remarks, ...record }) => record));
  } catch (error) {
    console.error("Could not load maintenance records:", error);
    response.status(503).json({ error: "Could not load maintenance records." });
  }
});

app.post("/api/maintenance", requireAuth, upload.array("files"), async (request, response) => {
  const { type, fromDate, toDate, description } = request.body;
  if (!type || !fromDate || !toDate || !description) {
    return response.status(400).json({ error: "All maintenance details are required." });
  }
  if (!["BreakDown", "Preventive"].includes(type)) {
    return response.status(400).json({ error: "Choose a valid maintenance type." });
  }
  if (toDate < fromDate) {
    return response.status(400).json({ error: "To Date cannot be before From Date." });
  }
  // Attachments are optional.
  const uploadedFiles = request.files || [];

  let transaction;
  let transactionStarted = false;
  try {
    const pool = await sql.connect(dbConfig);
    const departmentName = request.user.role === "Admin"
      ? request.body.department
      : request.user.department;
    if (typeof departmentName !== "string") {
      return response.status(400).json({ error: "Choose a valid department." });
    }

    const departmentResult = await pool.request()
      .input("name", sql.NVarChar(100), departmentName)
      .input("departmentId", sql.Int, request.user.departmentId)
      .query(`
        SELECT TOP (1) Id, Name
        FROM dbo.Departments
        WHERE Name = @name
          AND IsActive = 1
          AND (@departmentId IS NULL OR Id = @departmentId OR @departmentId = 0)
      `);
    if (!departmentResult.recordset.length) {
      return response.status(403).json({ error: "You cannot create records for that department." });
    }

    transaction = new sql.Transaction(pool);
    await transaction.begin();
    transactionStarted = true;
    const result = await new sql.Request(transaction)
      .input("department", sql.NVarChar(100), departmentResult.recordset[0].Name)
      .input("type", sql.NVarChar(50), type)
      .input("fromDate", sql.Date, fromDate)
      .input("toDate", sql.Date, toDate)
      .input("description", sql.NVarChar(sql.MAX), description)
      .input("createdByUserId", sql.Int, request.user.id)
      .query(`
        INSERT INTO dbo.MaintenanceRecords
          (Department, MaintenanceType, FromDate, ToDate, Description, Status, CreatedByUserId)
        OUTPUT INSERTED.Id
        VALUES (@department, @type, @fromDate, @toDate, @description, N'Pending', @createdByUserId)
      `);

    const maintenanceId = result.recordset[0].Id;
    for (const file of uploadedFiles) {
      await new sql.Request(transaction)
        .input("maintenanceId", sql.Int, maintenanceId)
        .input("fileName", sql.NVarChar(255), file.originalname.split(/[\\/]/).pop().slice(0, 255))
        .input("mimeType", sql.NVarChar(255), file.mimetype.slice(0, 255))
        .input("fileData", sql.VarBinary(sql.MAX), file.buffer)
        .query(`
          INSERT INTO dbo.MaintenanceFiles
            (MaintenanceId, FileName, MimeType, FileData)
          VALUES (@maintenanceId, @fileName, @mimeType, @fileData)
        `);
    }

    await transaction.commit();
    response.status(201).json({ id: maintenanceId, status: "Pending" });
  } catch (error) {
    if (transaction && transactionStarted) {
      try {
        await transaction.rollback();
      } catch (rollbackError) {
        console.error("Maintenance transaction rollback failed:", rollbackError);
      }
    }
    console.error("Could not save maintenance record:", error);
    response.status(503).json({ error: "Could not save maintenance record." });
  }
});

// Only administrators can mark records completed (and add remarks).
app.patch("/api/maintenance/:id/status", requireAuth, requireAdmin, async (request, response) => {
  const id = Number(request.params.id);
  if (!Number.isInteger(id) || id < 1) {
    return response.status(400).json({ error: "Invalid record ID." });
  }
  if (request.body.status !== "Completed") {
    return response.status(400).json({ error: "Status must be Completed." });
  }
  const remarks = typeof request.body.remarks === "string" ? request.body.remarks.trim() : "";
  if (request.body.remarks !== undefined && typeof request.body.remarks !== "string") {
    return response.status(400).json({ error: "Remarks must be text." });
  }
  if (remarks.length > 1000) {
    return response.status(400).json({ error: "Remarks can be at most 1000 characters." });
  }

  try {
    const result = await (await sql.connect(dbConfig)).request()
      .input("id", sql.Int, id)
      .input("remarks", sql.NVarChar(1000), remarks || null)
      .query(`
        UPDATE dbo.MaintenanceRecords
        SET Status = N'Completed', Remarks = @remarks
        WHERE Id = @id AND Status = N'Pending'
      `);
    if (result.rowsAffected[0] === 0) {
      return response.status(404).json({ error: "Pending maintenance record not found." });
    }
    response.json({ id, status: "Completed", remarks: remarks || null });
  } catch (error) {
    console.error("Could not update maintenance status:", error);
    response.status(503).json({ error: "Could not update maintenance status." });
  }
});

// Types a browser may show in the page itself; anything else is downloaded,
// so an uploaded HTML or script file can never run on the portal's origin.
const inlineFileTypes = new Set([
  "application/pdf",
  "image/png",
  "image/jpeg",
  "image/gif",
  "image/webp",
  "text/plain"
]);

app.get("/api/maintenance/files/:fileId", requireAuth, requireAdmin, async (request, response) => {
  const fileId = Number(request.params.fileId);
  if (!Number.isInteger(fileId) || fileId < 1) {
    return response.status(400).json({ error: "Invalid file ID." });
  }

  try {
    const result = await (await sql.connect(dbConfig)).request()
      .input("fileId", sql.Int, fileId)
      .query(`
        SELECT FileName AS fileName, MimeType AS mimeType, FileData AS fileData
        FROM dbo.MaintenanceFiles
        WHERE Id = @fileId
      `);
    const file = result.recordset[0];
    if (!file) {
      return response.status(404).json({ error: "File not found." });
    }

    const mimeType = (file.mimeType || "").toLowerCase();
    const inline = inlineFileTypes.has(mimeType);
    const asciiName = file.fileName.replace(/[^\x20-\x7e]/g, "_").replace(/["\\]/g, "_");
    response.set({
      "Content-Type": inline ? mimeType : "application/octet-stream",
      "Content-Disposition": `${inline ? "inline" : "attachment"}; filename="${asciiName}"; filename*=UTF-8''${encodeURIComponent(file.fileName)}`,
      "Cache-Control": "private, no-store"
    });
    // Chrome's PDF viewer refuses to run in a sandboxed response, and a PDF
    // cannot script the portal anyway; sandbox everything else.
    if (mimeType !== "application/pdf") {
      response.set("Content-Security-Policy", "sandbox; default-src 'none'; img-src 'self'; style-src 'unsafe-inline'");
    }
    response.send(file.fileData);
  } catch (error) {
    console.error("Could not load maintenance file:", error);
    response.status(503).json({ error: "Could not load the file." });
  }
});

app.use("/api/admin", requireAuth, requireAdmin);

const exportColumns = [
  { key: "serial", header: "S.No", width: 7, kind: "number" },
  { key: "department", header: "Department", width: 18 },
  { key: "type", header: "Type", width: 13 },
  { key: "fromDate", header: "From Date", width: 12, kind: "date" },
  { key: "toDate", header: "To Date", width: 12, kind: "date" },
  { key: "description", header: "Description", width: 45 },
  { key: "status", header: "Status", width: 12 },
  { key: "remarks", header: "Remarks", width: 35 },
  { key: "attachments", header: "Attachments", width: 30 },
  { key: "createdOn", header: "Created On", width: 12, kind: "date" }
];

// Downloads the records matching the current filters as an Excel workbook.
app.get("/api/admin/maintenance/export", async (request, response) => {
  const { filters, error: filterError } = parseRecordFilters(request);
  if (filterError) {
    return response.status(400).json({ error: filterError });
  }

  try {
    const records = await findRecords(request.user, filters, { withFiles: true });
    const rows = records.map((record, index) => ({
      serial: index + 1,
      department: record.department,
      type: record.type === "BreakDown" ? "Breakdown" : record.type,
      fromDate: record.fromDate,
      toDate: record.toDate,
      description: record.description,
      status: record.status,
      remarks: record.remarks || "",
      attachments: record.files.map((file) => file.fileName).join("\n"),
      createdOn: record.createdAt ? new Date(record.createdAt).toISOString().slice(0, 10) : ""
    }));
    const workbook = createWorkbook("Maintenance Records", exportColumns, rows);
    const today = new Date().toISOString().slice(0, 10);
    response.set({
      "Content-Type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
      "Content-Disposition": `attachment; filename="maintenance-records-${today}.xlsx"`,
      "Cache-Control": "private, no-store"
    });
    response.send(workbook);
  } catch (error) {
    console.error("Could not export maintenance records:", error);
    response.status(503).json({ error: "Could not export maintenance records." });
  }
});

app.get("/api/admin/departments", async (_request, response) => {
  try {
    const result = await (await sql.connect(dbConfig)).request().query(`
      SELECT d.Id AS id, d.Name AS name, d.IsActive AS isActive,
             (SELECT COUNT(*) FROM dbo.Users u WHERE u.DepartmentId = d.Id AND u.IsActive = 1) AS activeEmployees
      FROM dbo.Departments d
      ORDER BY d.Name
    `);
    response.json(result.recordset);
  } catch (error) {
    console.error("Could not load department administration:", error);
    response.status(503).json({ error: "Could not load departments." });
  }
});

app.post("/api/admin/departments", async (request, response) => {
  const name = typeof request.body.name === "string" ? request.body.name.trim() : "";
  if (name.length < 2 || name.length > 100) {
    return response.status(400).json({ error: "Department name must be between 2 and 100 characters." });
  }

  try {
    const result = await (await sql.connect(dbConfig)).request()
      .input("name", sql.NVarChar(100), name)
      .query("INSERT INTO dbo.Departments (Name) OUTPUT INSERTED.Id, INSERTED.Name VALUES (@name)");
    response.status(201).json({ id: result.recordset[0].Id, name: result.recordset[0].Name, isActive: true });
  } catch (error) {
    if (error.number === 2627 || error.number === 2601) {
      return response.status(409).json({ error: "That department already exists." });
    }
    console.error("Could not create department:", error);
    response.status(503).json({ error: "Could not create department." });
  }
});

app.patch("/api/admin/departments/:id", async (request, response) => {
  const id = Number(request.params.id);
  const { isActive } = request.body;
  if (!Number.isInteger(id) || id < 1 || typeof isActive !== "boolean") {
    return response.status(400).json({ error: "Provide a valid department and active state." });
  }

  try {
    const pool = await sql.connect(dbConfig);
    if (!isActive) {
      const assigned = await pool.request()
        .input("id", sql.Int, id)
        .query("SELECT COUNT(*) AS count FROM dbo.Users WHERE DepartmentId = @id AND IsActive = 1");
      if (assigned.recordset[0].count > 0) {
        return response.status(409).json({ error: "Reassign or deactivate department employees before deactivating it." });
      }
    }

    const result = await pool.request()
      .input("id", sql.Int, id)
      .input("isActive", sql.Bit, isActive)
      .query("UPDATE dbo.Departments SET IsActive = @isActive WHERE Id = @id");
    if (!result.rowsAffected[0]) {
      return response.status(404).json({ error: "Department not found." });
    }
    response.json({ id, isActive });
  } catch (error) {
    console.error("Could not update department:", error);
    response.status(503).json({ error: "Could not update department." });
  }
});

app.get("/api/admin/users", async (_request, response) => {
  try {
    const result = await (await sql.connect(dbConfig)).request().query(`
      SELECT u.Id AS id, u.Username AS username, u.FullName AS fullName,
             u.Role AS role, u.DepartmentId AS departmentId,
             d.Name AS department, u.IsActive AS isActive, u.CreatedAt AS createdAt
      FROM dbo.Users u
      LEFT JOIN dbo.Departments d ON d.Id = u.DepartmentId
      ORDER BY u.Role, u.Username
    `);
    response.json(result.recordset);
  } catch (error) {
    console.error("Could not load user administration:", error);
    response.status(503).json({ error: "Could not load user accounts." });
  }
});

app.post("/api/admin/users", async (request, response) => {
  const username = typeof request.body.username === "string"
    ? request.body.username.trim().toLowerCase()
    : "";
  const fullName = typeof request.body.fullName === "string" ? request.body.fullName.trim() : "";
  const password = request.body.password;
  const role = request.body.role;
  const departmentId = request.body.departmentId ? Number(request.body.departmentId) : null;

  if (!validUsername(username)) {
    return response.status(400).json({ error: "Username must be 3-64 letters, numbers, dots, underscores, or hyphens." });
  }
  if (fullName.length < 2 || fullName.length > 150) {
    return response.status(400).json({ error: "Full name must be between 2 and 150 characters." });
  }
  if (!validPassword(password)) {
    return response.status(400).json({ error: "Password must be 12-128 characters." });
  }
  if (!["Admin", "Employee"].includes(role)) {
    return response.status(400).json({ error: "Choose a valid account role." });
  }
  if ((role === "Employee" && (!Number.isInteger(departmentId) || departmentId < 1))
    || (role === "Admin" && departmentId !== null)) {
    return response.status(400).json({ error: "Assign employees to a department and keep admin accounts unassigned." });
  }

  try {
    const pool = await sql.connect(dbConfig);
    if (role === "Employee") {
      const department = await pool.request()
        .input("departmentId", sql.Int, departmentId)
        .query("SELECT Id FROM dbo.Departments WHERE Id = @departmentId AND IsActive = 1");
      if (!department.recordset.length) {
        return response.status(400).json({ error: "Choose an active department." });
      }
    }

    const passwordHash = await hashPassword(password);
    const result = await pool.request()
      .input("username", sql.NVarChar(64), username)
      .input("fullName", sql.NVarChar(150), fullName)
      .input("passwordHash", sql.NVarChar(255), passwordHash)
      .input("role", sql.NVarChar(20), role)
      .input("departmentId", sql.Int, departmentId)
      .query(`
        INSERT INTO dbo.Users (Username, FullName, PasswordHash, Role, DepartmentId)
        OUTPUT INSERTED.Id, INSERTED.Username, INSERTED.FullName, INSERTED.Role, INSERTED.DepartmentId
        VALUES (@username, @fullName, @passwordHash, @role, @departmentId)
      `);
    response.status(201).json(result.recordset[0]);
  } catch (error) {
    if (error.number === 2627 || error.number === 2601) {
      return response.status(409).json({ error: "That username already exists." });
    }
    console.error("Could not create user:", error);
    response.status(503).json({ error: "Could not create user account." });
  }
});

app.patch("/api/admin/users/:id", async (request, response) => {
  const id = Number(request.params.id);
  const { isActive } = request.body;
  if (!Number.isInteger(id) || id < 1 || typeof isActive !== "boolean") {
    return response.status(400).json({ error: "Provide a valid account and active state." });
  }
  if (!isActive && id === request.user.id) {
    return response.status(400).json({ error: "You cannot deactivate your own account." });
  }

  let transaction;
  try {
    transaction = new sql.Transaction(await sql.connect(dbConfig));
    await transaction.begin(sql.ISOLATION_LEVEL.SERIALIZABLE);
    const account = await new sql.Request(transaction)
      .input("id", sql.Int, id)
      .query("SELECT Id, Role FROM dbo.Users WITH (UPDLOCK, HOLDLOCK) WHERE Id = @id");
    if (!account.recordset.length) {
      await transaction.rollback();
      return response.status(404).json({ error: "User account not found." });
    }
    if (!isActive && account.recordset[0].Role === "Admin") {
      const admins = await new sql.Request(transaction)
        .query("SELECT COUNT(*) AS count FROM dbo.Users WITH (UPDLOCK, HOLDLOCK) WHERE Role = N'Admin' AND IsActive = 1");
      if (admins.recordset[0].count <= 1) {
        await transaction.rollback();
        return response.status(409).json({ error: "The last active admin account cannot be deactivated." });
      }
    }

    await new sql.Request(transaction)
      .input("id", sql.Int, id)
      .input("isActive", sql.Bit, isActive)
      .query("UPDATE dbo.Users SET IsActive = @isActive WHERE Id = @id");
    if (!isActive) {
      await new sql.Request(transaction)
        .input("id", sql.Int, id)
        .query("DELETE FROM dbo.UserSessions WHERE UserId = @id");
    }
    await transaction.commit();
    response.json({ id, isActive });
  } catch (error) {
    if (transaction) {
      try {
        await transaction.rollback();
      } catch (rollbackError) {
        console.error("User state transaction rollback failed:", rollbackError);
      }
    }
    console.error("Could not update user account:", error);
    response.status(503).json({ error: "Could not update user account." });
  }
});

app.patch("/api/admin/users/:id/department", async (request, response) => {
  const id = Number(request.params.id);
  const departmentId = Number(request.body.departmentId);
  if (!Number.isInteger(id) || id < 1 || !Number.isInteger(departmentId) || departmentId < 1) {
    return response.status(400).json({ error: "Choose a valid user and department." });
  }

  let transaction;
  try {
    transaction = new sql.Transaction(await sql.connect(dbConfig));
    await transaction.begin(sql.ISOLATION_LEVEL.SERIALIZABLE);
    const account = await new sql.Request(transaction)
      .input("id", sql.Int, id)
      .query("SELECT Role FROM dbo.Users WITH (UPDLOCK, HOLDLOCK) WHERE Id = @id");
    if (!account.recordset.length) {
      await transaction.rollback();
      return response.status(404).json({ error: "User account not found." });
    }
    if (account.recordset[0].Role !== "Employee") {
      await transaction.rollback();
      return response.status(400).json({ error: "Only employee accounts can be assigned to a department." });
    }

    const department = await new sql.Request(transaction)
      .input("departmentId", sql.Int, departmentId)
      .query("SELECT Id FROM dbo.Departments WHERE Id = @departmentId AND IsActive = 1");
    if (!department.recordset.length) {
      await transaction.rollback();
      return response.status(400).json({ error: "Choose an active department." });
    }

    await new sql.Request(transaction)
      .input("id", sql.Int, id)
      .input("departmentId", sql.Int, departmentId)
      .query("UPDATE dbo.Users SET DepartmentId = @departmentId WHERE Id = @id");
    await new sql.Request(transaction)
      .input("id", sql.Int, id)
      .query("DELETE FROM dbo.UserSessions WHERE UserId = @id");
    await transaction.commit();
    response.json({ id, departmentId });
  } catch (error) {
    if (transaction) {
      try {
        await transaction.rollback();
      } catch (rollbackError) {
        console.error("User department transaction rollback failed:", rollbackError);
      }
    }
    console.error("Could not reassign employee department:", error);
    response.status(503).json({ error: "Could not reassign employee department." });
  }
});

app.patch("/api/admin/users/:id/password", async (request, response) => {
  const id = Number(request.params.id);
  const password = request.body.password;
  if (!Number.isInteger(id) || id < 1 || !validPassword(password)) {
    return response.status(400).json({ error: "Enter a valid account ID and a 12-128 character password." });
  }

  try {
    const passwordHash = await hashPassword(password);
    const pool = await sql.connect(dbConfig);
    const result = await pool.request()
      .input("id", sql.Int, id)
      .input("passwordHash", sql.NVarChar(255), passwordHash)
      .query("UPDATE dbo.Users SET PasswordHash = @passwordHash WHERE Id = @id");
    if (!result.rowsAffected[0]) {
      return response.status(404).json({ error: "User account not found." });
    }
    await pool.request()
      .input("id", sql.Int, id)
      .query("DELETE FROM dbo.UserSessions WHERE UserId = @id");
    response.json({ id, passwordReset: true });
  } catch (error) {
    console.error("Could not reset account password:", error);
    response.status(503).json({ error: "Could not reset account password." });
  }
});

function sendPortalPage(_request, response) {
  response.set("Cache-Control", "no-store");
  response.sendFile(path.join(__dirname, "index.html"));
}

// Logos and other static images for the page header.
app.use("/assets", express.static(path.join(__dirname, "assets"), {
  index: false,
  maxAge: "1d"
}));

app.get("/", sendPortalPage);
app.get(["/admin", "/admin/records", "/admin/accounts", "/admin/departments", "/employee", "/employee/records"], sendPortalPage);

app.use("/api", (_request, response) => {
  response.status(404).json({ error: "API endpoint not found." });
});
app.use((error, request, response, next) => {
  if (!request.path.startsWith("/api")) {
    return next(error);
  }
  console.error("API request failed:", error);
  const isClientError = error instanceof multer.MulterError || error instanceof SyntaxError;
  response.status(isClientError ? 400 : 500).json({
    error: isClientError ? error.message : "The request could not be completed."
  });
});

async function bootstrapAdmin() {
  const username = process.env.BOOTSTRAP_ADMIN_USERNAME || "admin";
  const fullName = process.env.BOOTSTRAP_ADMIN_FULLNAME || "Administrator";
  const password = process.env.BOOTSTRAP_ADMIN_PASSWORD || "ChangeMe123!";

  const pool = await sql.connect(dbConfig);
  const existingAdmin = await pool.request().query(
    "SELECT TOP (1) Id FROM dbo.Users WHERE Role = N'Admin' AND IsActive = 1"
  );
  if (existingAdmin.recordset.length) {
    console.log("Bootstrap admin skipped: an active admin already exists.");
    return;
  }

  const passwordHash = await hashPassword(password);
  await pool.request()
    .input("username", sql.NVarChar(64), username.toLowerCase())
    .input("fullName", sql.NVarChar(150), fullName.slice(0, 150))
    .input("passwordHash", sql.NVarChar(255), passwordHash)
    .query(`
      INSERT INTO dbo.Users (Username, FullName, PasswordHash, Role, DepartmentId)
      VALUES (@username, @fullName, @passwordHash, N'Admin', NULL)
    `);
  console.log("Bootstrap administrator created.");
}

const port = Number(process.env.PORT || 3002);
const host = process.env.HOST || "127.0.0.1";
const server = app.listen(port, host, () => {
  console.log(`Maintenance app running at http://localhost:${port}`);
  bootstrapAdmin().catch((error) => {
    console.error("Bootstrap admin setup failed:", error.message);
    console.error("Check SQL Server is running, database.sql has been run, and the SQL_* values in .env are correct.");
  });
});

server.on("error", (error) => {
  if (error.code === "EADDRINUSE") {
    console.error(`Port ${port} is already in use. Use the existing server or set PORT to another available port.`);
    process.exitCode = 1;
    return;
  }
  console.error("Could not start the maintenance app:", error);
  process.exitCode = 1;
});
