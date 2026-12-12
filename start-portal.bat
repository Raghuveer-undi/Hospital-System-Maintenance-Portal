@echo off
title Hospital Maintenance Portal
cd /d "%~dp0"

REM 1. Make sure SQL Server Express is running
sc query "MSSQL$SQLEXPRESS" | find "RUNNING" >nul
if errorlevel 1 (
  echo Starting SQL Server Express...
  net start "MSSQL$SQLEXPRESS" >nul 2>&1
  if errorlevel 1 (
    echo Could not start SQL Server. Right-click start-portal.bat and choose "Run as administrator".
    pause
    exit /b 1
  )
)

REM 2. Install packages if missing
if not exist node_modules (
  echo Installing packages...
  call npm install || (pause & exit /b 1)
)

REM 3. If the portal is already running, just open it
netstat -ano | find "127.0.0.1:3002" | find "LISTENING" >nul
if not errorlevel 1 (
  echo The portal is already running.
  start "" http://localhost:3002
  timeout /t 3 >nul
  exit /b 0
)

REM 4. Start the portal and open the browser
echo Starting Hospital Maintenance Portal at http://localhost:3002
echo Keep this window open while using the portal. Press Ctrl+C to stop.
start "" cmd /c "timeout /t 3 >nul & start http://localhost:3002"
node server.js
pause
