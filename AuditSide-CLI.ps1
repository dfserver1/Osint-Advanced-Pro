param(
    [string]$ExportPath = ".\Reportes",
    [string]$Format = "CSV"
)
Write-Host "=========================================" -ForegroundColor Cyan
Write-Host " AuditSide Core Lite (Community Edition) " -ForegroundColor Cyan
Write-Host "=========================================" -ForegroundColor Cyan

$root = $PSScriptRoot
$cat8 = Join-Path $root "Modules\Categories\Cat08.Access.psm1"
$cat10 = Join-Path $root "Modules\Categories\Cat10.Network.psm1"

if(Test-Path $cat8) { Import-Module $cat8 -Force -DisableNameChecking }
if(Test-Path $cat10) { Import-Module $cat10 -Force -DisableNameChecking }

Write-Host "[*] Iniciando motor de escaneo (Categorías 8 y 10)..."
$findings = @()

if (Get-Command "Invoke-Cat08AccessAudit" -ErrorAction SilentlyContinue) {
    Write-Host "[+] Auditando Identidad y Accesos..."
    $findings += Invoke-Cat08AccessAudit -ProjectRoot $root
}
if (Get-Command "Invoke-Cat10NetworkAudit" -ErrorAction SilentlyContinue) {
    Write-Host "[+] Auditando Red..."
    $findings += Invoke-Cat10NetworkAudit -ProjectRoot $root
}

if (-not (Test-Path $ExportPath)) { New-Item -ItemType Directory -Path $ExportPath -Force | Out-Null }
$outFile = Join-Path $ExportPath "AuditSide_Lite_Report.$Format"

if($Format -eq "CSV"){
    $findings | Export-Csv -Path $outFile -NoTypeInformation -Encoding UTF8
} else {
    $findings | ConvertTo-Json -Depth 5 | Set-Content $outFile -Encoding UTF8
}

Write-Host "[V] Auditoría finalizada. Reporte generado en: $outFile" -ForegroundColor Green
Write-Host "Para reportes C-Level en HTML, Seguridad Zero Trust y XDR, adquiere AuditSide Enterprise." -ForegroundColor Yellow
