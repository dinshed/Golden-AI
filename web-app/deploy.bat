@echo off
REM Publishes this folder to Firebase Hosting (project golden-ai-1996b).
cd /d "%~dp0"

where node >nul 2>nul
if errorlevel 1 (
  echo Node.js is not installed. Install the LTS version from https://nodejs.org, then run this file again.
  pause
  exit /b 1
)

echo Signing in to Firebase (a browser window opens if you are not signed in yet)...
call npx --yes firebase-tools login
if errorlevel 1 goto failed

echo Publishing Harbour AI...
call npx --yes firebase-tools deploy --only hosting --project golden-ai-1996b
if errorlevel 1 goto failed

echo.
echo Done. Open https://golden-ai-1996b.web.app and press Ctrl+F5 to see Harbour AI.
pause
exit /b 0

:failed
echo.
echo Something went wrong - copy the message above and send it to Claude.
pause
exit /b 1
