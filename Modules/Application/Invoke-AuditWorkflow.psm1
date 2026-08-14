Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Orquestador Principal del Motor de Auditoría AuditSide Enterprise.
.DESCRIPTION
    Ejecuta categorías individuales de auditoría (1-13) o la auditoría completa consolidada (CategoryId = 0 o 100),
    agregando todos los hallazgos técnicos empíricos y métricas de seguridad.
#>

function Invoke-AuditWorkflow {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string]$ProjectRoot,
        [int]$CategoryId = 0,
        [string]$LogPath,
        [hashtable]$ExtraParams = @{}
    )
    $startedAt = Get-Date

    $catRoutes = @{
        1  = @{ Module = 'Cat01.Purview.psm1';        Function = 'Invoke-Cat01Purview' }
        2  = @{ Module = 'Cat02.Azure.psm1';          Function = 'Invoke-Cat02Azure' }
        3  = @{ Module = 'Cat03.Logs.psm1';           Function = 'Invoke-Cat03Logs' }
        4  = @{ Module = 'Cat04.Hardening.psm1';      Function = 'Invoke-Cat04Hardening' }
        5  = @{ Module = 'Cat05.Compliance.psm1';     Function = 'Invoke-Cat05Compliance' }
        6  = @{ Module = 'Cat06.Automation.psm1';     Function = 'Invoke-Cat06Automation' }
        7  = @{ Module = 'Cat07.Forensics.psm1';       Function = 'Invoke-Cat07Forensics' }
        8  = @{ Module = 'Cat08.Access.psm1';          Function = 'Invoke-Cat08Access' }
        9  = @{ Module = 'Cat09.Hybrid.psm1';          Function = 'Invoke-Cat09Hybrid' }
        10 = @{ Module = 'Cat10.Network.psm1';         Function = 'Invoke-Cat10Network' }
        11 = @{ Module = 'Cat11.DataProtection.psm1'; Function = 'Invoke-Cat11DataProtection' }
        12 = @{ Module = 'Cat12.Continuous.psm1';     Function = 'Invoke-Cat12Continuous' }
        13 = @{ Module = 'Cat13.Frameworks.psm1';     Function = 'Invoke-Cat13Frameworks' }
    }

    $allFindings = @()
    $executedCategories = @()
    $singleCategoryName = $null
    $singleComplianceScore = $null
    $singleEvaluatedControls = $null

    # Determinar qué categorías ejecutar
    $categoriesToRun = @(if ($CategoryId -gt 0 -and $CategoryId -le 13) { $CategoryId } else { 1..13 })
    $totalCats = $categoriesToRun.Count
    $currentCatIndex = 0

    foreach ($catId in $categoriesToRun) {
        $currentCatIndex++
        $route = $catRoutes[$catId]
        if (-not $route) { continue }

        $modulePath = Join-Path $ProjectRoot "Modules\Categories\$($route.Module)"
        if (-not (Test-Path $modulePath)) { continue }

        try {
            Import-Module $modulePath -Force -DisableNameChecking
            $catParams = @{ ProjectRoot = $ProjectRoot; LogPath = $LogPath }
            foreach ($kv in $ExtraParams.GetEnumerator()) { $catParams[$kv.Key] = $kv.Value }

            $catResult = & $route.Function @catParams
            if ($catResult -and $catResult.Findings) {
                $allFindings += $catResult.Findings
            }
            if ($catResult -and $catResult.Category) {
                $singleCategoryName = $catResult.Category
            }
            if ($catResult -and $catResult.PSObject.Properties['ComplianceScore']) {
                $singleComplianceScore = $catResult.ComplianceScore
            }
            if ($catResult -and $catResult.PSObject.Properties['EvaluatedControls']) {
                $singleEvaluatedControls = $catResult.EvaluatedControls
            }
            $executedCategories += "Cat.$catId"

            # [UX Avanzada] Emitir telemetría de progreso hacia la UI/CLI
            $percentComplete = [math]::Floor(($currentCatIndex / $totalCats) * 100)
            Write-Progress -Activity "AuditSide Enterprise Engine" -Status "Evaluando: $($catResult.Category) (Cat.$catId)" -PercentComplete $percentComplete -CurrentOperation "Técnicas procesadas: $($catResult.Findings.Count)"
            # Mandar log informativo para la consola UI (pbMain y txtLog)
            Write-Information "Progreso interno: $percentComplete% completado (Categoría $catId - $($catResult.Findings.Count) hallazgos)"

        } catch {
            if ($LogPath) {
                Write-Verbose "Error ejecutando categoría ${catId}: $($_.Exception.Message)"
            }
        }
    }

    $catsCount = @($categoriesToRun).Count
    $categoryLabel = if ($catsCount -eq 1 -and $singleCategoryName) { $singleCategoryName } elseif ($catsCount -eq 1) { "Categoría $(@($categoriesToRun)[0])" } else { "Auditoría Completa Enterprise ($catsCount Categorías)" }

    $result = [pscustomobject]@{
        OperationId        = [guid]::NewGuid().Guid
        Workflow           = 'Invoke-AuditWorkflow'
        Category           = $categoryLabel
        CategoryId         = $CategoryId
        StartedAt          = $startedAt.ToString('s')
        EndedAt            = (Get-Date).ToString('s')
        Status             = 'Succeeded'
        ExecutedCategories = $executedCategories
        Findings           = $allFindings
        Summary            = @{
            TotalFindings = @($allFindings).Count
            Critical      = @(@($allFindings).Where({ $_.Severity -eq 'Critical' })).Count
            High          = @(@($allFindings).Where({ $_.Severity -eq 'High' })).Count
            Medium        = @(@($allFindings).Where({ $_.Severity -eq 'Medium' })).Count
            Low           = @(@($allFindings).Where({ $_.Severity -eq 'Low' })).Count
            Info          = @(@($allFindings).Where({ $_.Severity -eq 'Info' })).Count
        }
    }

    if ($singleComplianceScore) {
        $result | Add-Member -NotePropertyName 'ComplianceScore' -NotePropertyValue $singleComplianceScore -Force
    }

    if ($singleEvaluatedControls) {
        $result | Add-Member -NotePropertyName 'EvaluatedControls' -NotePropertyValue $singleEvaluatedControls -Force
    }

    if ($LogPath) {
        $logService = Join-Path $ProjectRoot 'Modules\Services\LoggingService.psm1'
        if (Test-Path $logService) {
            Import-Module $logService -Force -DisableNameChecking
            Write-AuditSideLog -Message "AuditWorkflow completado: $categoryLabel. Total Hallazgos: $($allFindings.Count)." -Level 'SUCCESS' -LogPath $LogPath
        }
    }

    return $result
}

Export-ModuleMember -Function Invoke-AuditWorkflow
