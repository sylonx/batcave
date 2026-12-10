# Batcave - Windows gelistirme ortami kurulumu (yonetici gerektirmez).
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
Write-Host "Hazir. Calistirmak icin: .\.venv\Scripts\batcave.exe"
