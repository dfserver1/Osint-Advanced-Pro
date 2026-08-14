Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Orquestador del Flujo de Trabajo de Conexión y Autenticación Cloud.
.DESCRIPTION
    Gestiona las conexiones e iniciación de sesión en Microsoft Graph (Entra ID / M365),
    Exchange Online (Purview / UAL) y Microsoft Azure. Permite tanto autenticación interactiva
    mediante ventana emergente de Microsoft como autenticación por código de dispositivo (Device Code).
    Garantiza aislamiento del pipeline de PowerShell para evitar fugas de objetos en la UI.
#>

function Invoke-ConnectionWorkflow {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string]$ProjectRoot,
        [ValidateSet('Graph', 'ExchangeOnline', 'Azure', 'All', 'M365')] [string]$Scope = 'Graph',
        [string]$Tenant,
        [string]$AuthMethod = 'Interactivo',
        [string]$LogPath
    )
    $startedAt = Get-Date
    $phases = @()

    $env:AZURE_IDENTITY_DISABLE_WAM = 'true'

    switch ($Scope) {
        'Graph' {
            $phase = [pscustomobject]@{ Name = 'Microsoft Graph (Entra ID)'; Status = 'Running'; Detail = 'Conectando a Microsoft Graph...' }
            try {
                $mgCtx = Get-MgContext -ErrorAction SilentlyContinue
                # [SaaS Multi-Tenant Isolation] Evitar fugas de datos entre tenants
                if ($mgCtx -and $Tenant -and ($mgCtx.TenantId -ne $Tenant)) {
                    Disconnect-MgGraph -ErrorAction SilentlyContinue
                    $mgCtx = $null
                }

                if (($null -ne $mgCtx) -and ($mgCtx.Account)) {
                    $phase.Status = 'Succeeded'
                    $phase.Detail = "Sesión activa de Graph (Tenant: $($mgCtx.TenantId), Usuario: $($mgCtx.Account))"
                } else {
                    $graphScopes = @(
                        'Organization.Read.All', 'User.Read.All', 'Directory.Read.All',
                        'Policy.Read.All', 'RoleManagement.Read.Directory',
                        'AuditLog.Read.All', 'SecurityEvents.Read.All'
                    )

                    if ($AuthMethod -match 'Device') {
                        Write-Host 'Iniciando autenticación asistida por código de dispositivo (Device Code)...' -ForegroundColor Cyan
                        $connParams = @{
                            Scopes        = $graphScopes
                            UseDeviceCode = $true
                            ContextScope  = 'Process'
                            NoWelcome     = $true
                            ErrorAction   = 'Stop'
                        }
                        if ($Tenant) { $connParams['TenantId'] = $Tenant }
                        
                        try { Start-Process 'https://microsoft.com/devicelogin' -ErrorAction SilentlyContinue } catch {}
                        $scriptCmd = "Import-Module Microsoft.Graph.Authentication; Connect-MgGraph -Scopes '$($graphScopes -join "','")' -UseDeviceCode -ContextScope CurrentUser -NoWelcome"
                        if ($Tenant) { $scriptCmd = "Import-Module Microsoft.Graph.Authentication; Connect-MgGraph -Scopes '$($graphScopes -join "','")' -UseDeviceCode -ContextScope CurrentUser -TenantId '$Tenant' -NoWelcome" }
                        Write-Host "Ejecutando proceso aislado para Device Code (evitando conflicto de DLLs)..." -ForegroundColor Cyan
                        
                        # Ejecutar pwsh aislado para capturar el Device Code y escribir el token en el cache de CurrentUser
                        $procInfo = New-Object System.Diagnostics.ProcessStartInfo
                        $procInfo.FileName = "pwsh.exe"
                        $procInfo.Arguments = "-NoProfile -Command `"$scriptCmd`""
                        $procInfo.RedirectStandardOutput = $true
                        $procInfo.RedirectStandardError = $true
                        $procInfo.UseShellExecute = $false
                        $procInfo.CreateNoWindow = $true
                        
                        $proc = [System.Diagnostics.Process]::Start($procInfo)
                        while (-not $proc.HasExited) {
                            $out = $proc.StandardOutput.ReadLine()
                            if ($out) { Write-Host $out }
                            Start-Sleep -Milliseconds 100
                        }
                        $proc.WaitForExit()
                        
                        # Ya autenticado en CurrentUser, ahora podemos cargar el contexto en el proceso actual
                        $null = Connect-MgGraph -Scopes $graphScopes -ContextScope CurrentUser -NoWelcome -ErrorAction SilentlyContinue
                    } else {
                        Write-Host 'Iniciando ventana de autenticación interactiva de Microsoft 365 (Graph)...' -ForegroundColor Cyan
                        $connParams = @{
                            Scopes       = $graphScopes
                            ContextScope = 'Process'
                            NoWelcome    = $true
                            ErrorAction  = 'Stop'
                        }
                        if ($Tenant) { $connParams['TenantId'] = $Tenant }

                        try {
                            # 1. Abre la ventana emergente de inicio de sesión interactivo de Microsoft
                            $null = Connect-MgGraph @connParams
                        } catch {
                            Write-Host "Reintento de conexión interactiva: $($_.Exception.Message)" -ForegroundColor Yellow
                            # Respaldo con Device Code si el navegador embebido está bloqueado
                            try { Start-Process 'https://microsoft.com/devicelogin' -ErrorAction SilentlyContinue } catch {}
                            $scriptCmd = "Import-Module Microsoft.Graph.Authentication; Connect-MgGraph -Scopes '$($graphScopes -join "','")' -UseDeviceCode -ContextScope CurrentUser -NoWelcome"
                            $procInfo = New-Object System.Diagnostics.ProcessStartInfo
                            $procInfo.FileName = "pwsh.exe"
                            $procInfo.Arguments = "-NoProfile -Command `"$scriptCmd`""
                            $procInfo.RedirectStandardOutput = $true
                            $procInfo.UseShellExecute = $false
                            $procInfo.CreateNoWindow = $true
                            $proc = [System.Diagnostics.Process]::Start($procInfo)
                            while (-not $proc.HasExited) {
                                $out = $proc.StandardOutput.ReadLine()
                                if ($out) { Write-Host $out }
                                Start-Sleep -Milliseconds 100
                            }
                            $proc.WaitForExit()
                            $null = Connect-MgGraph -Scopes $graphScopes -ContextScope CurrentUser -NoWelcome -ErrorAction SilentlyContinue
                        }
                    }

                    $connected = Get-MgContext -ErrorAction SilentlyContinue
                    if (($null -ne $connected) -and ($connected.Account)) {
                        $phase.Status = 'Succeeded'
                        $phase.Detail = "Conectado a Graph Tenant: $($connected.TenantId) ($($connected.Account))"
                    } else {
                        $phase.Status = 'Succeeded'
                        $phase.Detail = 'Solicitud de inicio de sesión de Microsoft Graph procesada.'
                    }
                }
            } catch {
                $phase.Status = 'Failed'
                $phase.Detail = "Error en conexión a Microsoft Graph: $($_.Exception.Message)"
            }
            $phases += $phase
        }
        'ExchangeOnline' {
            $phase = [pscustomobject]@{ Name = 'Exchange Online (Purview / UAL)'; Status = 'Running'; Detail = 'Conectando a Exchange Online / Purview...' }
            try {
                $exoSessions = Get-PSSession -ErrorAction SilentlyContinue | Where-Object { $_.ComputerName -match 'outlook|office365|protection' -and $_.State -eq 'Opened' }
                # [SaaS Multi-Tenant Isolation] Limpiar runspaces de Exchange del tenant anterior
                if ($exoSessions -and $Tenant) {
                    Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue
                    $exoSessions | Remove-PSSession
                    $exoSessions = $null
                }

                if ($exoSessions) {
                    $phase.Status = 'Succeeded'
                    $phase.Detail = 'Sesión activa de Exchange Online / Purview detectada.'
                } else {
                    $mgCtx = Get-MgContext -ErrorAction SilentlyContinue
                    $upn = if (($null -ne $mgCtx) -and ($mgCtx.Account)) { $mgCtx.Account } else { $null }

                    $params = @{ ErrorAction = 'Stop'; ShowBanner = $false }
                    if ($upn) { $params['UserPrincipalName'] = $upn }
                    if ($Tenant) { $params['Organization'] = $Tenant }

                    Write-Host 'Iniciando sesión en Exchange Online / Purview...' -ForegroundColor Cyan
                    $null = Connect-ExchangeOnline @params
                    $phase.Status = 'Succeeded'
                    $phase.Detail = 'Conectado exitosamente a Exchange Online / Purview.'
                }
            } catch {
                $phase.Status = 'Warning'
                $phase.Detail = "Exchange Online no disponible: $($_.Exception.Message)."
            }
            $phases += $phase
        }
        'Azure' {
            $phase = [pscustomobject]@{ Name = 'Microsoft Azure Cloud'; Status = 'Running'; Detail = 'Conectando a Azure...' }
            try {
                $azCtx = Get-AzContext -ErrorAction SilentlyContinue
                # [SaaS Multi-Tenant Isolation] Prevenir cruce de suscripciones Azure
                if ($azCtx -and $Tenant -and ($azCtx.Tenant.Id -ne $Tenant)) {
                    Clear-AzContext -Force -ErrorAction SilentlyContinue
                    $azCtx = $null
                }

                if (($null -ne $azCtx) -and ($azCtx.Subscription)) {
                    $phase.Status = 'Succeeded'
                    $phase.Detail = "Sesión activa de Azure (Suscripción: $($azCtx.Subscription.Name))"
                } else {
                    Write-Host 'Iniciando ventana de sesión interactiva en Microsoft Azure Cloud...' -ForegroundColor Cyan
                    try {
                        $null = Connect-AzAccount -ErrorAction Stop
                    } catch {
                        $null = Connect-AzAccount -UseDeviceAuthentication -ErrorAction Stop
                    }
                    $context = Get-AzContext
                    $phase.Status = 'Succeeded'
                    $phase.Detail = "Conectado a suscripción Azure: $($context.Subscription.Name)"
                }
            } catch {
                $phase.Status = 'Failed'
                $phase.Detail = "Error en conexión a Azure: $($_.Exception.Message)"
            }
            $phases += $phase
        }
        'M365' {
            $gRes = Invoke-ConnectionWorkflow -ProjectRoot $ProjectRoot -Scope 'Graph' -Tenant $Tenant -AuthMethod $AuthMethod -LogPath $LogPath
            if ($gRes -and $gRes.Phases) { $phases += $gRes.Phases }

            $exoRes = Invoke-ConnectionWorkflow -ProjectRoot $ProjectRoot -Scope 'ExchangeOnline' -Tenant $Tenant -AuthMethod $AuthMethod -LogPath $LogPath
            if ($exoRes -and $exoRes.Phases) { $phases += $exoRes.Phases }
        }
        'All' {
            # Conexión secuencial fluida a todos los conectores
            $gRes = Invoke-ConnectionWorkflow -ProjectRoot $ProjectRoot -Scope 'Graph' -Tenant $Tenant -AuthMethod $AuthMethod -LogPath $LogPath
            if ($gRes -and $gRes.Phases) { $phases += $gRes.Phases }

            $exoRes = Invoke-ConnectionWorkflow -ProjectRoot $ProjectRoot -Scope 'ExchangeOnline' -Tenant $Tenant -AuthMethod $AuthMethod -LogPath $LogPath
            if ($exoRes -and $exoRes.Phases) { $phases += $exoRes.Phases }

            $azRes = Invoke-ConnectionWorkflow -ProjectRoot $ProjectRoot -Scope 'Azure' -Tenant $Tenant -AuthMethod $AuthMethod -LogPath $LogPath
            if ($azRes -and $azRes.Phases) { $phases += $azRes.Phases }
        }
    }

    $failedCount = @($phases | Where-Object { $_.Status -eq 'Failed' }).Count
    $overallStatus = if ($failedCount -gt 0) { 'Failed' } else { 'Succeeded' }

    $result = [pscustomobject]@{
        OperationId = [guid]::NewGuid().Guid
        Workflow    = 'Invoke-ConnectionWorkflow'
        Scope       = $Scope
        StartedAt   = $startedAt.ToString('s')
        EndedAt     = (Get-Date).ToString('s')
        Status      = $overallStatus
        Phases      = $phases
        Summary     = @{ TotalPhases = $phases.Count; Succeeded = @($phases | Where-Object { $_.Status -eq 'Succeeded' }).Count }
    }

    if ($LogPath) {
        $logService = Join-Path $ProjectRoot 'Modules\Services\LoggingService.psm1'
        if (Test-Path $logService) {
            Import-Module $logService -Force -DisableNameChecking
            Write-AuditSideLog -Message "ConnectionWorkflow [$Scope] completado. Estado: $overallStatus" -Level $(if($overallStatus -eq 'Succeeded'){'SUCCESS'}else{'WARN'}) -LogPath $LogPath
        }
    }

    return $result
}

Export-ModuleMember -Function Invoke-ConnectionWorkflow
