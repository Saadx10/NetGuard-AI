@echo off
setlocal

where py >nul 2>nul
if errorlevel 1 (
    echo Python Launcher was not found. Install Python 3.13 from python.org first.
    pause
    exit /b 1
)

py -3.13 --version >nul 2>nul
if errorlevel 1 (
    echo Python 3.13 is required for the supplied XGBoost and SHAP model environment.
    echo Install Python 3.13, then run this file again.
    pause
    exit /b 1
)

if not exist .venv\Scripts\python.exe (
    py -3.13 -m venv .venv
    if errorlevel 1 goto :failed
)

call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
if errorlevel 1 goto :failed
pip install -r requirements.txt
if errorlevel 1 goto :failed

echo.
echo Setup complete.
echo Next: python scripts\smoke_test.py
echo Then: streamlit run app.py
pause
exit /b 0

:failed
echo.
echo Setup failed. Review the error above.
pause
exit /b 1
