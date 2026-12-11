@echo off
setlocal
set "PROXY_PYTHON=%LOCALAPPDATA%\Python\pythoncore-3.14-64\python.exe"
if not exist "%PROXY_PYTHON%" set "PROXY_PYTHON=python"
"%PROXY_PYTHON%" "%~dp0manage.py" start
if errorlevel 1 pause

