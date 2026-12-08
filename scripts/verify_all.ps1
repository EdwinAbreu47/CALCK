$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot

Write-Host "=== CALCK Global Verification ===" -ForegroundColor Cyan

Write-Host "`n[1/5] Rust (cargo test --workspace)" -ForegroundColor Yellow
Push-Location $root
cargo test --workspace
Pop-Location

Write-Host "`n[2/5] TypeScript (npm test)" -ForegroundColor Yellow
Push-Location "$root\packages\typescript"
npm test
Pop-Location

Write-Host "`n[3/5] .NET (dotnet test)" -ForegroundColor Yellow
Push-Location "$root\packages\dotnet\tests\Calck.Auth.Tests"
dotnet test
Pop-Location

Write-Host "`n[4/5] Python (pytest)" -ForegroundColor Yellow
if (Get-Command pytest -ErrorAction SilentlyContinue) {
    Push-Location "$root\packages\python"
    pytest
    Pop-Location
} else {
    Write-Host "SKIP: pytest not found in PATH" -ForegroundColor DarkGray
}

Write-Host "`n[5/5] Java (mvn test)" -ForegroundColor Yellow
if (Get-Command mvn -ErrorAction SilentlyContinue) {
    Push-Location "$root\packages\java"
    mvn test
    Pop-Location
} else {
    Write-Host "SKIP: mvn not found in PATH" -ForegroundColor DarkGray
}
