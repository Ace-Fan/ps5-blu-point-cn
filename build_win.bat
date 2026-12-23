@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Python 3 not found. Install Python 3.10+ from python.org and enable "Add to PATH".
  exit /b 1
)
if not exist payloads\ftpsrv.elf (
  echo [ERROR] payloads\ftpsrv.elf missing
  exit /b 1
)
if not exist payloads\pldmgr_v0.6.6.elf (
  echo [ERROR] payloads\pldmgr_v0.6.6.elf missing
  exit /b 1
)
py -3 -m pip install --upgrade pip
py -3 -m pip install pyinstaller
py -3 tools\gen_builtins.py
py -3 tools\gen_patches.py
py -3 -m PyInstaller --noconfirm --clean --onefile --console --uac-admin --name ps5-blu-point-cn ^
  --version-file version_info.txt ^
  --add-data "payloads;payloads" ^
  --add-data "external;external" ^
  --hidden-import auto_load --hidden-import exploit --hidden-import poc ^
  --hidden-import hotupdate --hidden-import hot_builtins --hidden-import hot_patches ^
  --hidden-import netenv --hidden-import offsets --hidden-import rop ^
  --hidden-import chains --hidden-import chains.relapse ^
  --hidden-import chains.relapse_offsets --hidden-import chains.relapse_stages ^
  ps5jail.py
if errorlevel 1 exit /b 1
echo.
echo Build OK: dist\ps5-blu-point-cn.exe
endlocal
