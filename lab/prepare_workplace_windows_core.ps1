param([switch]$Worker, [switch]$Refresh)

$ErrorActionPreference = 'Stop'
$root = Join-Path $env:SystemDrive 'OceanWorkplace'
$exchange = Join-Path $root 'exchange'
$account = 'OceanWorkplaceProbe'
$user = "$env:COMPUTERNAME\$account"

function Wait-FixtureAdapter {
    for ($attempt = 0; $attempt -lt 60; $attempt++) {
        $nic = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
        if ($nic) { return $nic.InterfaceIndex }
        Start-Sleep -Seconds 1
    }
    throw 'The Server Core fixture has no active private NIC.'
}

function Read-FixtureIdentity {
    $system = Get-CimInstance Win32_ComputerSystem
    $os = Get-CimInstance Win32_OperatingSystem
    return [ordered]@{
        machine = $env:COMPUTERNAME
        machineUUID = (Get-CimInstance Win32_ComputerSystemProduct).UUID
        domain = $system.Domain
        member = $system.PartOfDomain
        build = $os.BuildNumber
        bootTime = $os.LastBootUpTime.ToUniversalTime().ToString('o')
    }
}

function Read-WorkforceGrants($request, $domain) {
    $definition = @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class WorkplaceNativeLogin
{
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool LogonUser(string user, string domain, string password, int type,
                                       int provider, out SafeAccessTokenHandle token);
}
'@
    if (!('WorkplaceNativeLogin' -as [type])) { Add-Type -TypeDefinition $definition }
    $groups = @($request.accounts | ForEach-Object { [string]$_.groupSID })
    if ($groups.Count -ne 2 -or $groups[0] -eq $groups[1] -or
        ($groups | Where-Object { $_ -notmatch '^S-1-5-21(-[0-9]+){4}$' })) {
        throw 'The workforce fixture requires two distinct domain groups.'
    }
    foreach ($employee in $request.accounts) {
        if ($employee.userPrincipalName -notmatch ('^(finance|support)@' + [regex]::Escape($domain) + '$')) {
            throw 'The account does not belong to the disposable workforce.'
        }
        $handle = $null
        if (![WorkplaceNativeLogin]::LogonUser($employee.userPrincipalName, $null, $employee.password, 3, 3, [ref]$handle)) {
            throw [ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error())
        }
        try {
            $identity = [Security.Principal.WindowsIdentity]::new($handle.DangerousGetHandle())
            try {
                $granted = @($identity.Groups | Where-Object { $_.Value -in $groups } | ForEach-Object { $_.Value })
                if ($granted.Count -ne 1 -or $granted[0] -ne $employee.groupSID) {
                    throw 'The native Windows token contains different workplace group grants.'
                }
                [ordered]@{ userPrincipalName = $employee.userPrincipalName; groupSID = $granted[0]; nativeLogon = $true }
            } finally { $identity.Dispose() }
        } finally { $handle.Dispose() }
    }
}

if ($Worker) {
    $nic = Wait-FixtureAdapter
    $incoming = Join-Path $exchange 'request.json'
    $processing = Join-Path $root 'processing.json'
    while ($true) {
        if (!(Test-Path $incoming)) { Start-Sleep -Seconds 1; continue }
        Move-Item -LiteralPath $incoming -Destination $processing -Force
        $restart = $false
        $reply = Read-FixtureIdentity
        try {
            $request = Get-Content -LiteralPath $processing -Raw | ConvertFrom-Json
            $reply.requestId = [guid]::Parse([string]$request.requestId).ToString()
            $reply.action = [string]$request.action
            switch ($request.action) {
                'identity' {}
                'join' {
                    if ($request.domain -notmatch '^ad\.workplace-[0-9a-f]{10}\.ocean\.test$' -or
                        !$request.controller.EndsWith('.' + $request.domain) -or $reply.member) {
                        throw 'The join request does not target an unjoined disposable workplace.'
                    }
                    $dns = [ipaddress]::Parse([string]$request.dns)
                    if ($dns.AddressFamily -ne 'InterNetwork') { throw 'The private controller needs an IPv4 address.' }
                    Set-DnsClientServerAddress -InterfaceIndex $nic -ServerAddresses $dns.IPAddressToString
                    Clear-DnsClientCache
                    $password = ConvertTo-SecureString ([string]$request.password) -AsPlainText -Force
                    try {
                        $credential = [pscredential]::new([string]$request.principal, $password)
                        Add-Computer -DomainName $request.domain -Server $request.controller -Credential $credential -ErrorAction Stop
                    } finally {
                        $password.Dispose()
                    }
                    $restart = $true
                }
                'verify-domain' {
                    if (!$reply.member -or $reply.domain -ine $request.domain -or
                        !(Test-ComputerSecureChannel -Server $request.controller -ErrorAction Stop)) {
                        throw 'The Windows domain secure channel could not be verified.'
                    }
                    $reply.secureChannel = $true
                    $reply.privateAddresses = @(Get-NetIPAddress -InterfaceIndex $nic -AddressFamily IPv4 |
                                                ForEach-Object { $_.IPAddress })
                }
                'verify-staff' {
                    if (!$reply.member -or $reply.domain -ine $request.domain) {
                        throw 'Verify workforce grants on the joined workplace VM.'
                    }
                    $reply.staff = @(Read-WorkforceGrants $request $reply.domain)
                }
                default { throw 'Unknown workplace test action.' }
            }
            $reply.succeeded = $true
        } catch {
            $reply.succeeded = $false
            $reply.errorType = $_.Exception.GetType().Name
            $reply.errorCode = $_.Exception.HResult
        } finally {
            Remove-Item -LiteralPath $processing -Force
        }
        $response = Join-Path $exchange 'response.json'
        $reply | ConvertTo-Json -Compress | Set-Content -Encoding ASCII -Path "$response.tmp"
        Move-Item -LiteralPath "$response.tmp" -Destination $response -Force
        if ($restart) { shutdown.exe /r /t 5 /f | Out-Null; break }
    }
    return
}

$edition = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
if ($edition.InstallationType -ne 'Server Core' -or $edition.CurrentBuildNumber -ne '26100') {
    throw 'Use the Windows Server 2025 Core evaluation fixture.'
}
if ($Refresh) {
    Stop-ScheduledTask -TaskName OceanWorkplaceProbe
    Remove-NetFirewallRule -Name OceanWorkplaceProbeSMB
    $nic = Wait-FixtureAdapter
    Get-NetIPAddress -InterfaceIndex $nic -AddressFamily IPv4 -PrefixOrigin Manual |
        Remove-NetIPAddress -Confirm:$false
    Set-NetIPInterface -InterfaceIndex $nic -AddressFamily IPv4 -Dhcp Enabled
} else {
    $seed = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'fixture.secret') | ConvertFrom-Json
    $password = ConvertTo-SecureString ([string]$seed.password) -AsPlainText -Force
    try {
        New-LocalUser -Name $account -Password $password -PasswordNeverExpires | Out-Null
    } finally {
        $password.Dispose()
    }
    New-Item -ItemType Directory -Force -Path $exchange | Out-Null
    & icacls.exe $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "${user}:(RX)" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Unable to secure the fixture directory.' }
    & icacls.exe $exchange /grant:r "${user}:(OI)(CI)M" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Unable to secure the fixture exchange.' }
    New-SmbShare -Name OceanWorkplaceProbe -Path $exchange -ChangeAccess $user -EncryptData $true -CachingMode None | Out-Null
}
$script = Join-Path $root 'probe.ps1'
Copy-Item -LiteralPath $PSCommandPath -Destination $script -Force
$firewall = @{
    Name = 'OceanWorkplaceProbeSMB'; DisplayName = 'Workplace lab SMB probe'; Direction = 'Inbound'; Action = 'Allow'
    Protocol = 'TCP'; LocalPort = 445; RemoteAddress = '10.84.56.61'; Profile = 'Any'
}
New-NetFirewallRule @firewall | Out-Null
$powershell = Join-Path $PSHOME 'powershell.exe'
$command = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -Worker' -f $script
$action = New-ScheduledTaskAction -Execute $powershell -Argument $command
Register-ScheduledTask -TaskName OceanWorkplaceProbe -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -User SYSTEM -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName OceanWorkplaceProbe
$serial = [IO.Ports.SerialPort]::new('COM1',115200)
try {
    $serial.Open()
    $serial.WriteLine('OCEAN-WORKPLACE-CORE-BASE ' + (Read-FixtureIdentity | ConvertTo-Json -Compress))
} finally {
    $serial.Dispose()
}
