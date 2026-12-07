@echo off
setlocal EnableDelayedExpansion
title Autonomous Sub-5-Minute Containment ^& SOAR Kill-Switch Engine

:: Always resolve script directory safely (quotes handle "&" and spaces on Windows NTFS)
set "PROJECT_DIR=%~dp0"
pushd "%PROJECT_DIR%"

echo ============================================================================
echo  Autonomous Sub-5-Minute Containment ^& SOAR Kill-Switch Engine
echo  Windows Cross-Platform Launcher (Win 7 / 8 / 10 / 11 / Server)
echo ============================================================================
echo.
echo Select launch mode:
echo   [1] Portable Standalone Mode (Zero pip, Zero Docker - Python 3.8+ stdlib)
echo   [2] Docker Compose - Core Stack (Target App + DB + Simulator + SOAR + UI)
echo   [3] Docker Compose - Full Stack + Wazuh Single-Node SIEM (6+ GB RAM)
echo   [4] Run Automated Self-Test ^& Unit Test Suite
echo   [5] Stop Docker Compose Stack
echo   [Q] Quit
echo.
set /p "CHOICE=Enter choice [1-5, Q]: "

if /i "%CHOICE%"=="1" goto :PORTABLE
if /i "%CHOICE%"=="2" goto :DOCKER_CORE
if /i "%CHOICE%"=="3" goto :DOCKER_WAZUH
if /i "%CHOICE%"=="4" goto :TESTS
if /i "%CHOICE%"=="5" goto :DOCKER_DOWN
if /i "%CHOICE%"=="Q" goto :END
echo Invalid choice.
pause
goto :END

:FIND_PYTHON
set "PY_CMD="
where py >nul 2>&1 && (py -3 --version >nul 2>&1 && set "PY_CMD=py -3")
if not defined PY_CMD (
    where python >nul 2>&1 && (python --version >nul 2>&1 && set "PY_CMD=python")
)
if not defined PY_CMD (
    where python3 >nul 2>&1 && (python3 --version >nul 2>&1 && set "PY_CMD=python3")
)
exit /b 0

:PORTABLE
call :FIND_PYTHON
if not defined PY_CMD (
    echo [ERROR] Python 3.8+ was not found on PATH. Install Python from https://www.python.org/downloads/
    pause
    goto :END
)
echo Starting Portable IR Command Center on http://127.0.0.1:8501 ...
%PY_CMD% "portable\run_standalone.py" --host 127.0.0.1 --port 8501
pause
goto :END

:DOCKER_CORE
where docker >nul 2>&1 || (
    echo [ERROR] Docker Desktop not found. Use option [1] Portable Standalone Mode instead.
    pause
    goto :END
)
if not exist ".env" copy ".env.example" ".env" >nul
echo Launching core Docker Compose stack...
docker compose up -d --build
echo.
echo Streamlit IR Command Center: http://localhost:8501
echo SOAR Engine API Docs:        http://localhost:8000/docs
echo Target App Health:           http://localhost:8080/health
pause
goto :END

:DOCKER_WAZUH
where docker >nul 2>&1 || (
    echo [ERROR] Docker Desktop not found. Use option [1] Portable Standalone Mode instead.
    pause
    goto :END
)
if not exist ".env" copy ".env.example" ".env" >nul
echo Applying WSL2 vm.max_map_count=262144 for Wazuh Indexer...
wsl -d docker-desktop sysctl -w vm.max_map_count=262144 2>nul
if not exist "wazuh\certs\root-ca.pem" (
    echo Generating single-node Wazuh TLS certificates...
    docker compose --profile certs run --rm wazuh.certs
)
echo Launching full stack with Wazuh Single-Node SIEM...
docker compose --profile wazuh up -d --build
echo.
echo Streamlit IR Command Center: http://localhost:8501
echo Wazuh SIEM Dashboard:        https://localhost (admin / see .env)
pause
goto :END

:TESTS
call :FIND_PYTHON
if not defined PY_CMD (
    echo [ERROR] Python 3.8+ not found.
    pause
    goto :END
)
echo Running unit test suite...
%PY_CMD% -m unittest discover -s "tests" -v
echo.
echo Running portable end-to-end self-test...
%PY_CMD% "portable\run_standalone.py" --self-test
pause
goto :END

:DOCKER_DOWN
docker compose --profile wazuh down
echo Stack stopped.
pause

:END
popd
endlocal
