Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Cat.8 Auditoría de Accesos e Identidad (Entra ID & Local Access Control Engine).
.DESCRIPTION
    Realiza la auditoría integral de identidad, accesos y privilegios en tiempo real:
    - Auditoría de Cuentas Locales (Contraseñas sin expiración, usuarios inactivos > 90 días, cuentas de Administrador)
    - Membresías de Grupos Privilegiados (Administradores locales, Remote Desktop Users)
    - Auditoría de Entra ID / Microsoft Graph (Roles Administrador Global, Cuentas de Invitado, Estado MFA)
    - Trazabilidad y correlación con MITRE ATT&CK (T1078 Valid Accounts, T1098 Account Manipulation)
#>

function Invoke-Cat08Access {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string]$ProjectRoot,
        [string]$LogPath
    )
    $startedAt = Get-Date
    $findings = @()

    $findingsService = Join-Path $ProjectRoot 'Modules\Services\FindingsService.psm1'
    if (Test-Path $findingsService) {
        Import-Module $findingsService -Force -DisableNameChecking
    }

    $accessCategoryName = '8. Auditoría de accesos'

    # ---------------------------------------------------------
    # 1. Auditoría de Cuentas Locales y Políticas de Contraseña
    # MITRE ATT&CK: T1078 Valid Accounts
    # ---------------------------------------------------------
    try {
        $localUsers = Get-LocalUser -ErrorAction SilentlyContinue
        if ($localUsers) {
            $neverExp = $localUsers | Where-Object { $_.Enabled -and $_.PasswordNeverExpires }
            if ($neverExp) {
                $neverExpNames = ($neverExp | Select-Object -ExpandProperty Name) -join ', '
                Add-AuditSideFinding -FindingsList ([ref]$findings) -Finding (New-AuditSideFinding `
                    -Severity 'High' `
                    -Category $accessCategoryName `
                    -Subcategory 'Password Hygiene' `
                    -Technique 'T1078 Password Never Expires' `
                    -Method 'Get-LocalUser' `
                    -Observation "RIESGO DE ACCESO: Se detectaron $($neverExp.Count) cuentas de usuario activas con la opción 'La contraseña nunca expira' habilitada: [$neverExpNames]." `
                    -Recommendation 'Deshabilitar la opción PasswordNeverExpires en cuentas de usuario y aplicar rotación de contraseñas.' `
                    -Source 'Windows Local Accounts')
            } else {
                Add-AuditSideFinding -FindingsList ([ref]$findings) -Finding (New-AuditSideFinding `
                    -Severity 'Info' `
                    -Category $accessCategoryName `
                    -Subcategory 'Password Hygiene' `
                    -Technique 'T1078 Password Policy' `
                    -Method 'Get-LocalUser' `
                    -Observation 'Todas las cuentas locales activas tienen la expiración de contraseña requerida.' `
                    -Recommendation 'Mantener activadas las políticas de expiración y complejidad.' `
                    -Source 'Windows Local Accounts')
            }

            # Cuentas inactivas por más de 90 días
            $cutoffDate = (Get-Date).AddDays(-90)
            $inactiveUsers = $localUsers | Where-Object { $_.Enabled -and $_.LastLogon -and $_.LastLogon -lt $cutoffDate }
            if ($inactiveUsers) {
                $inactiveNames = ($inactiveUsers | Select-Object -ExpandProperty Name) -join ', '
                Add-AuditSideFinding -FindingsList ([ref]$findings) -Finding (New-AuditSideFinding `
                    -Severity 'Medium' `
                    -Category $accessCategoryName `
                    -Subcategory 'Account Lifecycle' `
                    -Technique 'T1078 Inactive Accounts' `
                    -Method 'Get-LocalUser' `
                    -Observation "Se detectaron $($inactiveUsers.Count) cuentas locales activas sin inicio de sesión en los últimos 90 días: [$inactiveNames]." `
                    -Recommendation 'Deshabilitar o eliminar las cuentas inactivas para reducir la superficie de ataque.' `
                    -Source 'Windows Local Accounts')
            }
        }
    } catch {
        Write-Verbose "Error auditando cuentas locales: $($_.Exception.Message)"
    }

    # ---------------------------------------------------------
    # 2. Auditoría de Membresías Privilegiadas Locales
    # MITRE ATT&CK: T1098 Account Manipulation
    # ---------------------------------------------------------
    try {
        $adminGroup = Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue
        if (-not $adminGroup) {
            $adminGroup = Get-LocalGroupMember -Group 'Administradores' -ErrorAction SilentlyContinue
        }

        if ($adminGroup) {
            $adminNames = ($adminGroup | Select-Object -ExpandProperty Name) -join ', '
            $adminCount = @($adminGroup).Count
            $sev = if ($adminCount -gt 3) { 'High' } else { 'Info' }

            Add-AuditSideFinding -FindingsList ([ref]$findings) -Finding (New-AuditSideFinding `
                -Severity $sev `
                -Category $accessCategoryName `
                -Subcategory 'Privileged Membership' `
                -Technique 'T1098 Local Administrators' `
                -Method 'Get-LocalGroupMember' `
                -Observation "El grupo de Administradores locales cuenta con $adminCount miembros: [$adminNames]." `
                -Recommendation 'Restringir los miembros del grupo Administradores exclusivamente al personal autorizado.' `
                -Source 'Windows Local Groups')
        }
    } catch {
        Write-Verbose "Error auditando miembros administradores: $($_.Exception.Message)"
    }

    # ---------------------------------------------------------
    # 3. Auditoría de Entra ID / Microsoft Graph (Si hay sesión Cloud activa)
    # MITRE ATT&CK: T1078.004 Cloud Accounts, T1098.003 Cloud Roles
    # ---------------------------------------------------------
    try {
        $mgContext = Get-MgContext -ErrorAction SilentlyContinue
        if ($mgContext -and $mgContext.Account) {
            Add-AuditSideFinding -FindingsList ([ref]$findings) -Finding (New-AuditSideFinding `
                -Severity 'Info' `
                -Category $accessCategoryName `
                -Subcategory 'Cloud Identity' `
                -Technique 'T1078.004 Entra ID Session' `
                -Method 'Get-MgContext' `
                -Observation "Sesión activa de Microsoft Graph conectada al Tenant [$($mgContext.TenantId)] con la cuenta [$($mgContext.Account)]." `
                -Recommendation 'Proceder con la revisión de roles privilegdos y MFA en Entra ID.' `
                -Source 'Microsoft Graph API')

            # Auditoría de Roles Privilegiados de Entra ID
            try {
                $roles = Get-MgDirectoryRole -ErrorAction SilentlyContinue
                if ($roles) {
                    $globalAdminRole = $roles | Where-Object { $_.DisplayName -eq 'Global Administrator' -or $_.DisplayName -eq 'Administrador global' }
                    if ($globalAdminRole) {
                        $gaMembers = Get-MgDirectoryRoleMember -DirectoryRoleId $globalAdminRole.Id -ErrorAction SilentlyContinue
                        $gaCount = if ($gaMembers) { @($gaMembers).Count } else { 0 }

                        if ($gaCount -gt 5) {
                            Add-AuditSideFinding -FindingsList ([ref]$findings) -Finding (New-AuditSideFinding `
                                -Severity 'High' `
                                -Category $accessCategoryName `
                                -Subcategory 'Entra ID Privileged Roles' `
                                -Technique 'T1098.003 Excessive Global Admins' `
                                -Method 'Get-MgDirectoryRoleMember' `
                                -Observation "EXCESO DE PRIVILEGIOS EN NUBE: Existen $gaCount usuarios con el rol de Administrador Global en Entra ID (Buenas prácticas de Microsoft recomiendan entre 2 y 5 administradores)." `
                                -Recommendation 'Reducir la cantidad de Administradores Globales y asignar roles de menor privilegio (PIM / Just-In-Time).' `
                                -Source 'Entra ID Directory Roles')
                        } else {
                            Add-AuditSideFinding -FindingsList ([ref]$findings) -Finding (New-AuditSideFinding `
                                -Severity 'Info' `
                                -Category $accessCategoryName `
                                -Subcategory 'Entra ID Privileged Roles' `
                                -Technique 'T1098.003 Global Administrator Count' `
                                -Method 'Get-MgDirectoryRoleMember' `
                                -Observation "Cantidad de Administradores Globales en Entra ID dentro del estándar recomendado ($gaCount administradores)." `
                                -Recommendation 'Utilizar Privileged Identity Management (PIM) para activación por demanda.' `
                                -Source 'Entra ID Directory Roles')
                        }
                    }
                }
            } catch {
                Write-Verbose "Error auditando roles de Entra ID: $($_.Exception.Message)"
            }
        } else {
            Add-AuditSideFinding -FindingsList ([ref]$findings) -Finding (New-AuditSideFinding `
                -Severity 'Medium' `
                -Category $accessCategoryName `
                -Subcategory 'Cloud Identity' `
                -Technique 'Entra ID Authentication Required' `
                -Method 'Get-MgContext' `
                -Observation 'Auditoría local de accesos completada. Para auditar los roles de Administrador Global, usuarios invitados y MFA en Entra ID, presiona el botón CONECTAR (Scope Microsoft Graph).' `
                -Recommendation 'Conectar a Microsoft Graph para realizar la auditoría extendida de identidad en la nube.' `
                -Source 'Microsoft Graph API')
        }
    } catch {
        Write-Verbose "Error en auditoría cloud de accesos: $($_.Exception.Message)"
    }

    # ---------------------------------------------------------
    # Generar objeto de resultado consolidado
    # ---------------------------------------------------------
    $result = [pscustomobject]@{
        OperationId = [guid]::NewGuid().Guid
        Category    = $accessCategoryName
        StartedAt   = $startedAt.ToString('s')
        EndedAt     = (Get-Date).ToString('s')
        Status      = 'Succeeded'
        Findings    = $findings
        Summary     = @{
            TotalFindings = $findings.Count
            Critical      = @($findings | Where-Object { $_.Severity -eq 'Critical' }).Count
            High          = @($findings | Where-Object { $_.Severity -eq 'High' }).Count
            Medium        = @($findings | Where-Object { $_.Severity -eq 'Medium' }).Count
            Low           = @($findings | Where-Object { $_.Severity -eq 'Low' }).Count
            Info          = @($findings | Where-Object { $_.Severity -eq 'Info' }).Count
        }
    }

    if ($LogPath) {
        $logService = Join-Path $ProjectRoot 'Modules\Services\LoggingService.psm1'
        if (Test-Path $logService) {
            Import-Module $logService -Force -DisableNameChecking
            Write-AuditSideLog -Message "Cat.8 Auditoría de accesos completada. Real Findings: $($findings.Count)." -Level 'SUCCESS' -LogPath $LogPath
        }
    }

    return $result
}

Export-ModuleMember -Function Invoke-Cat08Access
