@echo off
setlocal
cd /d "%~dp0"
for %%F in (app.py prepare_runtime.py requirements.txt src\catalog.py data\flows.npz data\network-intrusion-dataset.zip) do (
    if not exist "%%F" goto incomplete
)
if exist ".venv\Scripts\python.exe" goto prepare
echo Creating the local Python environment...
py -3 -c "import sys; sys.exit(sys.version_info < (3,11))" >nul 2>&1
if errorlevel 1 goto try_python
py -3 -m venv .venv
if errorlevel 1 goto failed
goto prepare

:try_python
python -c "import sys; sys.exit(sys.version_info < (3,11))" >nul 2>&1
if errorlevel 1 goto missing
python -m venv .venv
if errorlevel 1 goto failed
goto prepare

:prepare
".venv\Scripts\python.exe" -I prepare_runtime.py
if errorlevel 1 goto failed
set "PYTHONPATH=%CD%\.venv\stdlib-fix"
".venv\Scripts\python.exe" -c "from secrets import SystemRandom"
if errorlevel 1 goto failed
".venv\Scripts\python.exe" -c "import importlib.util as u, sys; sys.exit(any(u.find_spec(p) is None for p in ('streamlit', 'numpy', 'pandas', 'reportlab', 'psutil', 'sklearn')))" >nul 2>&1
if not errorlevel 1 goto run

:install
echo Installing packages into .venv. Internet access is needed for setup.
setlocal
set "SSLKEYLOGFILE="
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto failed
endlocal

:run
if /i "%~1"=="--setup" exit /b 0
".venv\Scripts\python.exe" -m streamlit run app.py --server.address=localhost --browser.gatherUsageStats=false
if errorlevel 1 goto failed
exit /b 0

:incomplete
echo The project folder is incomplete. Right-click SOC_Alert_Triage_Kaggle.zip
echo and choose Extract All. Run this launcher from the extracted folder.
goto failed

:missing
echo Install Python 3.11 or newer with the Python launcher, then retry.
:failed
echo See README.md for manual setup instructions.
if "%~1"=="" pause
exit /b 1

