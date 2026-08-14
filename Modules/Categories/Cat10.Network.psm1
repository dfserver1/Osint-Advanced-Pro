Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Cat.10 Auditoría de Red (Network Topology, Listening Sockets & Firewall Inspection Engine).
.DESCRIPTION
    Realiza la inspección técnica en tiempo real de la superficie de red local y exposición de puertos:
    - Puertos TCP en escucha (Listening Ports) y servicios críticos expuestos (RDP 3389, SMB 445, WinRM 5985/5986, Telnet 23, FTP 21)
    - Adaptadores de red e interfaces de red activas (Direccionamiento IP, DHCP vs Estático)
    - Servidores DNS configurados y postura de resolución de nombres
    - Reglas de Firewall de entrada permisivas (Inbound Any-Any rules)
    - Trazabilidad y correlación con MITRE ATT&CK (T1046 Network Service Discovery, T1021 Remote Services)
#>

function Invoke-Cat10Network {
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

    $networkCategoryName = '10. Auditoría de red'

    # ---------------------------------------------------------
    # 1. Auditoría de Puertos TCP en Escucha (Listening Ports)
    # MITRE ATT&CK: T1046 Network Service Discovery, T1021 Remote Services
    # ---------------------------------------------------------
    try {
        $listeningSockets = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue
        if ($listeningSockets) {
            $listeningPorts = $listeningSockets | Select-Object -ExpandProperty LocalPort -Unique | Sort-Object

            # Puertos críticos de alto riesgo
            $criticalPorts = @{
                3389 = 'RDP (Remote Desktop Protocol)'
                445  = 'SMB (Server Message Block)'
                5985 = 'WinRM HTTP (Windows Remote Management)'
                5986 = 'WinRM HTTPS (Windows Remote Management)'
                21   = 'FTP (File Transfer Protocol - Inseguro)'
                23   = 'Telnet (Inseguro)'
                22   = 'SSH (Secure Shell)'
            }

            $exposedCritical = @()
            foreach ($port in $listeningPorts) {
                if ($criticalPorts.ContainsKey([int]$port)) {
                    $exposedCritical += [pscustomobject]@{
                        Port    = $port
                        Service = $criticalPorts[[int]$port]
                    }
                }
            }

            if ($exposedCritical) {
                foreach ($item in $exposedCritical) {
                    $sev = if ($item.Port -eq 21 -or $item.Port -eq 23 -or $item.Port -eq 445) { 'High' } else { 'Medium' }
                    Add-AuditSideFinding -FindingsList ([ref]$findings) -Finding (New-AuditSideFinding `
                        -Severity $sev `
                        -Category $networkCategoryName `
                        -Subcategory 'Listening Services' `
                        -Technique "T1021 / T1046 Exposed Port $($item.Port)" `
                        -Method 'Get-NetTCPConnection (State Listen)' `
                        -Observation "PUERTO CRÍTICO EXPUESTO: El puerto TCP $($item.Port) [$($item.Service)] se encuentra en estado LISTEN en el equipo local." `
                        -Recommendation "Restringir el acceso al puerto $($item.Port) únicamente a subredes de administración autorizadas vía Windows Firewall." `
                        -Source 'Windows TCP/IP Stack')
                }
            } else {
                Add-AuditSideFinding -FindingsList ([ref]$findings) -Finding (New-AuditSideFinding `
                    -Severity 'Info' `
                    -Category $networkCategoryName `
                    -Subcategory 'Listening Services' `
                    -Technique 'T1046 Network Service Discovery' `
                    -Method 'Get-NetTCPConnection' `
                    -Observation "Se detectaron $($listeningPorts.Count) puertos en escucha (Puertos: $($listeningPorts -join ', ')). Ningún puerto inseguro de alto riesgo (21, 23) expuesto." `
                    -Recommendation 'Revisar periódicamente los sockets en escucha y cerrar servicios no requeridos.' `
                    -Source 'Windows TCP/IP Stack')
            }
        }
    } catch {
        Write-Verbose "Error auditando puertos en escucha: $($_.Exception.Message)"
    }

    # ---------------------------------------------------------
    # 2. Auditoría de Adaptadores de Red y Direccionamiento IP
    # ---------------------------------------------------------
    try {
        $adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } -ErrorAction SilentlyContinue
        if ($adapters) {
            foreach ($adapter in $adapters) {
                $ipConfig = Get-NetIPConfiguration -InterfaceIndex $adapter.InterfaceIndex -ErrorAction SilentlyContinue
                $ipv4 = if ($ipConfig -and $ipConfig.IPv4Address) { ($ipConfig.IPv4Address | Select-Object -ExpandProperty IPAddress) -join ', ' } else { 'N/A' }
                $dhcpStatus = if ($ipConfig -and $ipConfig.DhcpServer) { "DHCP Servidor: $($ipConfig.DhcpServer.ServerAddress)" } else { 'IP Estática / DHCP Inactivo' }

                Add-AuditSideFinding -FindingsList ([ref]$findings) -Finding (New-AuditSideFinding `
                    -Severity 'Info' `
                    -Category $networkCategoryName `
                    -Subcategory 'Network Interface Posture' `
                    -Technique 'Network Interface Discovery' `
                    -Method 'Get-NetAdapter & Get-NetIPConfiguration' `
                    -Observation "Interfaz activa [$($adapter.Name)] ($($adapter.InterfaceDescription)). IPv4: [$ipv4]. Modo: [$dhcpStatus]. Velocidad: $($adapter.LinkSpeed)." `
                    -Recommendation 'Garantizar que las interfaces de red utilicen DNS y direccionamiento proporcionados por servidores corporativos validados.' `
                    -Source 'Windows Network Adapter')
            }
        }
    } catch {
        Write-Verbose "Error auditando adaptadores de red: $($_.Exception.Message)"
    }

    # ---------------------------------------------------------
    # 3. Auditoría de Servidores DNS y Resolución de Nombres
    # ---------------------------------------------------------
    try {
        $dnsServers = Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses.Count -gt 0 }
        if ($dnsServers) {
            $allDnsIPs = ($dnsServers | Select-Object -ExpandProperty ServerAddresses | Select-Object -Unique)
            $dnsStr = $allDnsIPs -join ', '

            Add-AuditSideFinding -FindingsList ([ref]$findings) -Finding (New-AuditSideFinding `
                -Severity 'Info' `
                -Category $networkCategoryName `
                -Subcategory 'DNS Configuration' `
                -Technique 'DNS Server Discovery' `
                -Method 'Get-DnsClientServerAddress' `
                -Observation "Servidores DNS IPv4 configurados en el sistema: [$dnsStr]." `
                -Recommendation 'Verificar que los servidores DNS utilicen filtrado de dominios maliciosos (DNS Sinkhole / Umbrella / Defender for Endpoint).' `
                -Source 'Windows DNS Client')
        }
    } catch {
        Write-Verbose "Error auditando servidores DNS: $($_.Exception.Message)"
    }

    # ---------------------------------------------------------
    # 4. Auditoría de Reglas de Firewall de Entrada Permisivas (Inbound Rules)
    # ---------------------------------------------------------
    try {
        $inboundRules = Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow -ErrorAction SilentlyContinue
        if ($inboundRules) {
            # Filtrar reglas permisivas para cualquier origen
            $anyRules = $inboundRules | Where-Object { $_.Profile -match 'Public|Any' -and $_.PrimaryStatus -eq 'OK' }
            $anyCount = if ($anyRules) { @($anyRules).Count } else { 0 }

            Add-AuditSideFinding -FindingsList ([ref]$findings) -Finding (New-AuditSideFinding `
                -Severity 'Info' `
                -Category $networkCategoryName `
                -Subcategory 'Firewall Rules' `
                -Technique 'Inbound Firewall Rule Audit' `
                -Method 'Get-NetFirewallRule' `
                -Observation "Se analizaron $($inboundRules.Count) reglas de entrada activas. Reglas activas aplicables a perfil público: $anyCount." `
                -Recommendation 'Revisar y minimizar las excepciones de entrada en el Firewall para reducir la exposición perimetral.' `
                -Source 'Windows NetSecurity')
        }
    } catch {
        Write-Verbose "Error auditando reglas de firewall: $($_.Exception.Message)"
    }

    # ---------------------------------------------------------
    # Generar objeto de resultado consolidado
    # ---------------------------------------------------------
    $result = [pscustomobject]@{
        OperationId = [guid]::NewGuid().Guid
        Category    = $networkCategoryName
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
            Write-AuditSideLog -Message "Cat.10 Auditoría de red completada. Real Findings: $($findings.Count)." -Level 'SUCCESS' -LogPath $LogPath
        }
    }

    return $result
}

Export-ModuleMember -Function Invoke-Cat10Network
