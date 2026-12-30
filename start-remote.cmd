@echo off
chcp 65001 >nul
setlocal
set "APP_DIR=%~dp0"
if "%APP_DIR:~-1%"=="\" set "APP_DIR=%APP_DIR:~0,-1%"
if not defined WINDOWS_MCP_NAME set "WINDOWS_MCP_NAME=%COMPUTERNAME%"

set "PY_EXE=%APPDATA%\uv\tools\windows-mcp\Scripts\python.exe"
if not exist "%PY_EXE%" set "PY_EXE=python"

"%PY_EXE%" "%APP_DIR%\serve_named.py" serve --config "%APP_DIR%\remote.toml" 1>>"%APP_DIR%\remote.log" 2>>"%APP_DIR%\remote.error.log"
