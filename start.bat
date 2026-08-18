@echo off
chcp 65001 >nul
title AngleHook
cd /d "%~dp0"

echo.
echo   ============================================
echo     AngleHook - AI 代码审计平台
echo   ============================================
echo.

:: 检测 Python (优先使用虚拟环境)
if exist "%~dp0.venv\Scripts\python.exe" (
    set "PY=%~dp0.venv\Scripts\python.exe"
) else (
    set "PY=python"
)

"%PY%" --version >nul 2>&1
if %errorlevel% neq 0 (
    echo   [错误] 未检测到 Python，请先运行 install.bat 或安装 Python 3.9+
    pause
    exit /b 1
)

:: 依赖检查
"%PY%" -c "import click, rich, openai, yaml, jinja2, fastapi, uvicorn" >nul 2>&1
if errorlevel 1 (
    echo   [安装] 正在安装依赖...
    "%PY%" -m pip install -r ai_security_agent\requirements.txt -q
    if errorlevel 1 (
        echo   [错误] 依赖安装失败
        pause
        exit /b 1
    )
    echo   [成功] 依赖安装成功
    echo.
)

:menu
echo   请选择运行模式:
echo.
echo     [1] 快速扫描当前目录
echo     [2] 扫描指定目录
echo     [3] 启动 Web 前端
echo     [4] 无 AI 模式扫描
echo     [q] 退出
echo.

set /p choice="   请输入选择: "

if "%choice%"=="1" goto scan_current
if "%choice%"=="2" goto scan_target
if "%choice%"=="3" goto web
if "%choice%"=="4" goto scan_noai
if "%choice%"=="q" exit /b 0
if "%choice%"=="Q" exit /b 0
echo   无效选择，请重试
goto menu

:scan_current
echo.
echo   [运行] 扫描当前目录...
"%PY%" -m ai_security_agent.cli scan .
echo.
goto end

:scan_target
echo.
set /p target="   请输入目标目录路径: "
echo.
echo   [运行] 扫描 %target% ...
"%PY%" -m ai_security_agent.cli scan "%target%"
echo.
goto end

:web
echo.
echo   [运行] Web 前端: http://localhost:8000
start "" /b cmd /c "timeout /t 3 /nobreak >nul & start http://localhost:8000"
"%PY%" -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
echo.
goto end

:scan_noai
echo.
set /p target="   请输入目标目录路径 (回车=当前目录): "
if "%target%"=="" set target=.
echo.
echo   [运行] 无 AI 扫描 %target% ...
"%PY%" -m ai_security_agent.cli scan "%target%" --no-ai
echo.
goto end

:end
echo.
pause
goto menu
