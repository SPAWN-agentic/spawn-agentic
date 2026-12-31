@echo off
setlocal
set "ATLAS_RAW=%~dp0"
set "ATLAS_SHELL=%~dp0shell"
if "%ATLAS_RAW:~-2%"==":\" (
    set "ATLAS_ROOT=%ATLAS_RAW%."
) else if "%ATLAS_RAW:~-1%"=="\" (
    set "ATLAS_ROOT=%ATLAS_RAW:~0,-1%"
) else (
    set "ATLAS_ROOT=%ATLAS_RAW%"
)
set "PYTHONPATH=%ATLAS_SHELL%;%PYTHONPATH%"
set "PYTHONDONTWRITEBYTECODE=1"

if exist "%ATLAS_SHELL%\python\win\python.exe" (
    "%ATLAS_SHELL%\python\win\python.exe" -m atlas_core --root "%ATLAS_ROOT%" %*
    exit /b %ERRORLEVEL%
)

where py >nul 2>&1
if %ERRORLEVEL%==0 (
    py -3 -c "import sys; assert sys.version_info >= (3, 10)" >nul 2>&1
    if %ERRORLEVEL%==0 (
        py -3 -m atlas_core --root "%ATLAS_ROOT%" %*
        exit /b %ERRORLEVEL%
    )
)

for %%V in (Python313 Python312 Python311 Python310) do (
    if exist "%LOCALAPPDATA%\Programs\Python\%%V\python.exe" (
        "%LOCALAPPDATA%\Programs\Python\%%V\python.exe" -m atlas_core --root "%ATLAS_ROOT%" %*
        exit /b %ERRORLEVEL%
    )
)

where python >nul 2>&1
if %ERRORLEVEL%==0 (
    python -c "import sys; assert sys.version_info >= (3, 10)" >nul 2>&1
    if %ERRORLEVEL%==0 (
        python -m atlas_core --root "%ATLAS_ROOT%" %*
        exit /b %ERRORLEVEL%
    )
)

echo [ATLAS] Python 3.10+ not found. Install Python 3.10+ or place an embedded runtime in shell\python\win\python.exe.
exit /b 1
