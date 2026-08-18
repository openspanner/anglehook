@echo off
chcp 65001 >nul
title AngleHook 一键安装
cd /d "%~dp0"

echo.
echo   ============================================
echo     AngleHook - AI 代码审计平台 一键安装
echo   ============================================
echo.

:: ---- 检测 Python ----
python --version >nul 2>&1
if errorlevel 1 (
    echo   [错误] 未检测到 Python，请先安装 Python 3.9+
    echo         下载地址: https://www.python.org/downloads/
    echo         安装时请勾选 "Add python.exe to PATH"
    pause
    exit /b 1
)

:: ---- 校验版本 >= 3.9 ----
python -c "import sys; sys.exit(0 if sys.version_info >= (3,9) else 1)" >nul 2>&1
if errorlevel 1 (
    echo   [错误] Python 版本过低，需要 3.9 及以上
    pause
    exit /b 1
)

set "VENV_PY=%~dp0.venv\Scripts\python.exe"

:: ---- 创建虚拟环境 ----
if not exist "%VENV_PY%" (
    echo   [1/3] 创建虚拟环境 .venv ...
    python -m venv "%~dp0.venv"
    if errorlevel 1 (
        echo   [错误] 虚拟环境创建失败
        pause
        exit /b 1
    )
) else (
    echo   [1/3] 虚拟环境已存在，跳过
)

:: ---- 升级 pip ----
echo   [2/3] 升级 pip ...
"%VENV_PY%" -m pip install --upgrade pip -q

:: ---- 安装依赖 ----
echo   [3/3] 安装依赖 (ai_security_agent\requirements.txt) ...
"%VENV_PY%" -m pip install -r "%~dp0ai_security_agent\requirements.txt"
if errorlevel 1 (
    echo.
    echo   [错误] 依赖安装失败，请检查网络后重试
    pause
    exit /b 1
)

echo.
echo   [完成] 安装成功！
echo.
if not exist "%~dp0.env" (
    echo   [提示] 未找到 .env 文件，请参考 README 配置大模型密钥后使用
) else (
    echo   [提示] 请确认 .env 中已填入真实的大模型密钥
)
echo         双击 start.bat 即可启动
echo.
pause
