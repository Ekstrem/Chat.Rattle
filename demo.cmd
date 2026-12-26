@echo off
setlocal
cd /d "%~dp0" || exit /b 1
if not exist ".tools\preflight\messages_api.exe" goto missing
if not exist ".tools\pg\bin\initdb.exe" goto missing
set "PYTHON=%USERPROFILE%\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe"
if not exist "%PYTHON%" set "PYTHON=python.exe"
"%PYTHON%" -B -X utf8 tools\live.py .tools\preflight\messages_api.exe --pg-bin .tools\pg\bin --demo
exit /b %errorlevel%
:missing
echo Build the Windows preflight and unpack PostgreSQL as described in README.md.
exit /b 1
