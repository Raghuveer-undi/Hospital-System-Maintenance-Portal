# Hospital Maintenance Portal

## Quick start (this PC)

1. Double-click `start-portal.bat`. It starts SQL Server Express if it is stopped, starts the portal, and opens http://localhost:3002. Keep its window open while you use the portal.
2. Sign in with the administrator account: the username is `BOOTSTRAP_ADMIN_USERNAME` and the password is `BOOTSTRAP_ADMIN_PASSWORD` in `.env`.
3. To stop the portal, press Ctrl+C in that window or close it.

This PC runs SQL Server 2022 Express (instance `SQLEXPRESS`) on TCP port 1433 with SQL Server Authentication enabled. `.env` uses `SQL_SERVER=localhost`, `SQL_PORT=1433`, and an empty `SQL_INSTANCE`. The SQL Server service starts automatically with Windows.

The administrator account already exists. To change its password, sign in and use **Reset password** on the admin dashboard, then put the new password in `.env` (or clear it there). Editing `.env` alone does not change the stored password.

## Setup (new machine)

1. Run `database.sql` against the configured SQL Server. It is safe to rerun and adds the hospital departments, user/session tables, and maintenance audit column without deleting existing records.
2. Edit the local `.env` file. Set `SQL_SERVER`, `SQL_DATABASE`, `SQL_INSTANCE` or `SQL_PORT`, and the SQL Server Authentication `SQL_USER` and `SQL_PASSWORD`. Do not send credentials in chat or commit `.env`. For a named instance such as `SQLEXPRESS`, leave `SQL_PORT` blank; for a fixed TCP port, set `SQL_PORT` and leave `SQL_INSTANCE` blank.
3. Set `BOOTSTRAP_ADMIN_USERNAME` and a unique `BOOTSTRAP_ADMIN_PASSWORD` of 12-128 characters in `.env`. The first active admin is created on startup only if one does not already exist. Once that account is created, clear the bootstrap password from `.env`.
4. From this folder, run `npm start` and open `http://localhost:3002`. Confirm the database connection at `http://localhost:3002/api/health`; a healthy connection returns `{"status":"connected"}`. If port 3002 is already in use, stop the existing app in its terminal with Ctrl+C, or start on another port:

   ```powershell
   $env:PORT = "3002"
   npm start
   ```

   Then open the matching localhost port.

## Access model

- Administrators can manage departments and accounts, assign employee departments, reset passwords, and see all maintenance records.
- Employees can view and update maintenance records only for their assigned active department.
- Passwords are stored as salted scrypt hashes. Login sessions use random, hashed tokens in the database and HttpOnly, SameSite cookies.
- Production deployments must use HTTPS. Set `NODE_ENV=production` behind a correctly configured HTTPS reverse proxy to enable Secure session cookies. Keep the application bound to localhost unless network access is intentionally configured and protected.

The initial departments are Emergency, Cardiology, Pharmacy, Laboratory, Radiology, IT, HR, and Facilities. Administrators can add, deactivate, and reactivate departments.
