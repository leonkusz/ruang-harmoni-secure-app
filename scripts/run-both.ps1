$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Python = Join-Path $Root ".venv\Scripts\python.exe"
if (-not (Test-Path $Python)) { Write-Host "Buat virtual environment dan install requirements terlebih dahulu." -ForegroundColor Yellow; exit 1 }
Start-Process powershell -ArgumentList "-NoExit", "-ExecutionPolicy", "Bypass", "-Command", "Set-Location '$Root'; & '$Python' 'scripts\run_app.py' vulnerable"
Start-Process powershell -ArgumentList "-NoExit", "-ExecutionPolicy", "Bypass", "-Command", "Set-Location '$Root'; & '$Python' 'scripts\run_app.py' patched"
Write-Host "Dua instance dijalankan. Non-Patched: http://127.0.0.1:8001 | Patched: http://127.0.0.1:8002"
