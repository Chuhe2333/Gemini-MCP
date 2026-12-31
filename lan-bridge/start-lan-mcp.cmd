@echo off
chcp 65001 >nul
setlocal
set "APP_DIR=%~dp0"
if "%APP_DIR:~-1%"=="\" set "APP_DIR=%APP_DIR:~0,-1%"

if not defined LAN_MCP_NAME set "LAN_MCP_NAME=%COMPUTERNAME%"
if not defined LAN_MCP_BIND set "LAN_MCP_BIND=0.0.0.0"
if not defined LAN_MCP_PORT set "LAN_MCP_PORT=8001"
if not defined LAN_MCP_UPSTREAM_HOST set "LAN_MCP_UPSTREAM_HOST=127.0.0.1"
if not defined LAN_MCP_UPSTREAM_PORT set "LAN_MCP_UPSTREAM_PORT=8000"

if not defined LAN_MCP_CONFIG (
  if exist "%APP_DIR%\remote.toml" (
    set "LAN_MCP_CONFIG=%APP_DIR%\remote.toml"
  ) else (
    set "LAN_MCP_CONFIG=%APP_DIR%\..\remote.toml"
  )
)

set "PY_EXE=%APPDATA%\uv\tools\windows-mcp\Scripts\python.exe"
if not exist "%PY_EXE%" set "PY_EXE=python"

set "EXTRA_ARGS="
if defined LAN_MCP_IP set "EXTRA_ARGS=%EXTRA_ARGS% --lan-ip "%LAN_MCP_IP%""
if defined LAN_MCP_SUBNET set "EXTRA_ARGS=%EXTRA_ARGS% --subnet-prefix "%LAN_MCP_SUBNET%""

"%PY_EXE%" "%APP_DIR%\lan_mcp_bridge.py" --name "%LAN_MCP_NAME%" --config "%LAN_MCP_CONFIG%" --bind "%LAN_MCP_BIND%" --port "%LAN_MCP_PORT%" --upstream-host "%LAN_MCP_UPSTREAM_HOST%" --upstream-port "%LAN_MCP_UPSTREAM_PORT%"%EXTRA_ARGS% 1>>"%APP_DIR%\lan_mcp_bridge.log" 2>>"%APP_DIR%\lan_mcp_bridge.error.log"
