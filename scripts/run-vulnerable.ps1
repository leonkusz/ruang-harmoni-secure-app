$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
if (-not (Test-Path ".venv\Scripts\python.exe")) { Write-Host "Buat virtual environment dan install requirements terlebih dahulu." -ForegroundColor Yellow; exit 1 }
& ".venv\Scripts\python.exe" "scripts\run_app.py" vulnerable
