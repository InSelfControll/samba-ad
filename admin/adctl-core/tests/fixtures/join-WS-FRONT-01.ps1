# adctl domain join script for WS-FRONT-01 (ad.example.com)
# Generated 2026-12-04 10:00:00 UTC by alice; the pre-staged account expires 2026-12-05 10:00:00 UTC.
#
# Run in an ELEVATED PowerShell on the Windows machine that should become
# WS-FRONT-01:   Set-ExecutionPolicy -Scope Process Bypass -Force; & .\join-WS-FRONT-01.ps1
#
# What it does: points DNS at the domain controllers, checks DNS/ports/time,
# renames the computer if needed (reboot, then continues), joins the domain
# with the ONE-TIME machine password below (no admin credential involved),
# sets the time service to the domain hierarchy and asks for a reboot.
#
# This file contains a one-time secret. Delete it after the join.
#Requires -Version 5.1
[CmdletBinding()]
param(
  # Do not restart automatically (you restart yourself when asked).
  [switch]$NoReboot,
  # Leave the DNS client settings alone (DNS already points at the DCs).
  [switch]$SkipDns
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Domain = 'ad.example.com'
$NetBios = 'EXAMPLE'
$ComputerName = 'WS-FRONT-01'
$AccountOU = 'OU=Windows,OU=Computers,DC=ad,DC=example,DC=com'
$DnsServers = @('192.0.2.10', '192.0.2.11')
$Dcs = @(
  @{ Name = 'dc1'; Fqdn = 'dc1.ad.example.com'; Ip = '192.0.2.10' },
  @{ Name = 'dc2'; Fqdn = 'dc2.ad.example.com'; Ip = '192.0.2.11' }
)
$MachinePassword = 'GOLDEN-ONE-TIME-PASSWORD-0123456789abcdef'
$AdctlUrl = 'https://10.0.11.14:8443'

$StateDir = Join-Path $env:ProgramData 'adctl'
$SavedScript = Join-Path $StateDir ("join-" + $ComputerName + ".ps1")
$RunOnceKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
$RunOnceName = 'adctl-join'

function Step([string]$m) { Write-Host ("==> " + $m) -ForegroundColor Cyan }
function Note([string]$m) { Write-Host ("    " + $m) }
function Fail([string]$m) {
  Write-Host ""
  Write-Host ("ABORT: " + $m) -ForegroundColor Red
  Write-Host "Nothing else was changed. Fix the cause and run the script again (it is safe to re-run)."
  exit 1
}
function Cleanup-Secrets {
  if (Test-Path $SavedScript) { Remove-Item -Force $SavedScript -ErrorAction SilentlyContinue }
  Remove-ItemProperty -Path $RunOnceKey -Name $RunOnceName -ErrorAction SilentlyContinue
}

# ---- 1. elevation ----------------------------------------------------------
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Fail "this script must run in an elevated PowerShell (right-click > Run as administrator)."
}
Step ("adctl join: " + $ComputerName + " -> " + $Domain)

$cs = Get-CimInstance Win32_ComputerSystem
if ($cs.PartOfDomain) {
  if ($cs.Domain -ieq $Domain) {
    Note ("this computer is already a member of " + $Domain + " (" + $env:COMPUTERNAME + ").")
    Cleanup-Secrets
    exit 0
  }
  Fail ("this computer is a member of another domain (" + $cs.Domain + "). Leave it first (Remove-Computer).")
}

# ---- 2. DNS client -> domain controllers --------------------------------------
if (-not $SkipDns) {
  Step "DNS: pointing the active adapter at the domain controllers"
  $route = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
    Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1
  if (-not $route) { Fail "no IPv4 default route: the machine has no network connection." }
  $ifIndex = $route.InterfaceIndex
  $adapter = Get-NetAdapter -InterfaceIndex $ifIndex
  $before = (Get-DnsClientServerAddress -InterfaceIndex $ifIndex -AddressFamily IPv4).ServerAddresses
  New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
  $record = Join-Path $StateDir ("dns-before-" + $ifIndex + ".json")
  if (-not (Test-Path $record)) {
    @{ interface = $adapter.Name; ifIndex = $ifIndex; servers = @($before); saved = (Get-Date).ToString('o') } |
      ConvertTo-Json | Set-Content -Path $record -Encoding UTF8
  }
  Note ("adapter " + $adapter.Name + " (ifIndex " + $ifIndex + "); previous DNS servers: " + ($(if ($before) { $before -join ', ' } else { '(DHCP/none)' })))
  Note ("previous values recorded in " + $record)
  Set-DnsClientServerAddress -InterfaceIndex $ifIndex -ServerAddresses $DnsServers
  Clear-DnsClientCache
  Note ("DNS servers now: " + ($DnsServers -join ', '))
}

# ---- 3. preflight ----------------------------------------------------------
Step "Preflight: DNS SRV record of the domain"
$srvName = "_ldap._tcp.dc._msdcs." + $Domain
try {
  $srv = Resolve-DnsName -Name $srvName -Type SRV -DnsOnly -ErrorAction Stop | Where-Object { $_.Type -eq 'SRV' }
} catch { $srv = $null }
if (-not $srv) {
  Fail ("cannot resolve " + $srvName + ". The DNS servers (" + ($DnsServers -join ', ') + ") are not the domain controllers or are unreachable.")
}
foreach ($s in $srv) { Note ("SRV -> " + $s.NameTarget + ":" + $s.Port) }

Step "Preflight: TCP ports 88/389/445/464 on every domain controller"
$portsFailed = @()
foreach ($dc in $Dcs) {
  foreach ($port in 88, 389, 445, 464) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
      $async = $client.BeginConnect($dc.Ip, $port, $null, $null)
      if (-not $async.AsyncWaitHandle.WaitOne(3000, $false) -or -not $client.Connected) { throw "timeout" }
      $client.EndConnect($async)
      Note ($dc.Name + " " + $dc.Ip + ":" + $port + " ok")
    } catch {
      $portsFailed += ($dc.Name + " " + $dc.Ip + ":" + $port)
      Note ($dc.Name + " " + $dc.Ip + ":" + $port + " FAILED")
    } finally { $client.Close() }
  }
}
if ($portsFailed.Count -gt 0) {
  Fail ("unreachable: " + ($portsFailed -join ', ') + ". Check the firewall/VLAN between this machine and the DCs.")
}

Step "Preflight: clock offset against a domain controller (limit 5 minutes)"
Start-Service w32time -ErrorAction SilentlyContinue
$offset = $null
foreach ($dc in $Dcs) {
  $out = & w32tm /stripchart /computer:$($dc.Ip) /samples:1 /dataonly 2>&1
  $line = ($out | Select-String -Pattern ',\s*([+-]\d+\.\d+)s' | Select-Object -Last 1)
  if ($line) { $offset = [double]$line.Matches[0].Groups[1].Value; $offsetDc = $dc.Name; break }
}
if ($null -eq $offset) {
  Fail "w32tm could not measure the time offset against any DC (UDP 123 blocked, or the Windows Time service is not running)."
}
Note ("offset vs " + $offsetDc + ": " + $offset + " s")
if ([math]::Abs($offset) -gt 300) {
  Fail ("clock offset " + $offset + " s exceeds 5 minutes. Set the clock (or run: w32tm /resync) and try again.")
}

# ---- 4. rename first if the name differs ------------------------------------
if ($env:COMPUTERNAME -ine $ComputerName) {
  Step ("Rename: " + $env:COMPUTERNAME + " -> " + $ComputerName + " (a restart is required before the join)")
  New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
  # keep a copy for the continuation after the restart (unless this already is the copy)
  if ((Resolve-Path $PSCommandPath).Path -ine $SavedScript) { Copy-Item -Force $PSCommandPath $SavedScript }
  # only Administrators and SYSTEM may read the saved copy (it holds the one-time password)
  & icacls $SavedScript /inheritance:r /grant:r '*S-1-5-32-544:(F)' '*S-1-5-18:(F)' | Out-Null
  $cmd = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "' + $SavedScript + '"'
  New-Item -Path $RunOnceKey -Force | Out-Null
  Set-ItemProperty -Path $RunOnceKey -Name $RunOnceName -Value $cmd
  Rename-Computer -NewName $ComputerName -Force
  Write-Host ""
  Write-Host "The computer was renamed. It must RESTART to apply the name; after you log on" -ForegroundColor Yellow
  Write-Host "again as a local administrator the join continues automatically (RunOnce)." -ForegroundColor Yellow
  Write-Host ("If it does not, run the saved copy: " + $SavedScript) -ForegroundColor Yellow
  if ($NoReboot) { Write-Host "Restart now, then log on again."; exit 0 }
  Write-Host "Restarting in 10 seconds (shutdown /a to cancel)..."
  & shutdown.exe /r /t 10 /f /c "adctl: applying the new computer name before the domain join"
  exit 0
}

# ---- 5. join with the one-time machine password -------------------------------
Step ("Join: " + $Domain + " as " + $ComputerName + " (pre-staged account in " + $AccountOU + ")")
# NETSETUP_JOIN_DOMAIN (0x1) | NETSETUP_JOIN_UNSECURE (0x40) | NETSETUP_MACHINE_PWD_PASSED (0x80):
# authenticate as the computer account with the pre-set password; Windows then
# rotates the machine password. No user credential is passed.
$JoinFlags = 0x1 -bor 0x40 -bor 0x80
$joined = $false
$wmiCode = $null
try {
  $wcs = Get-WmiObject -Class Win32_ComputerSystem
  $r = $wcs.JoinDomainOrWorkgroup($Domain, $MachinePassword, $null, $null, $JoinFlags)
  $wmiCode = $r.ReturnValue
  if ($wmiCode -eq 0) { $joined = $true; Note "joined (Win32_ComputerSystem.JoinDomainOrWorkgroup, unsecured join with the machine password)" }
  else { Note ("JoinDomainOrWorkgroup returned " + $wmiCode) }
} catch { Note ("JoinDomainOrWorkgroup failed: " + $_.Exception.Message) }
if (-not $joined) {
  Note "trying Add-Computer -Options UnsecuredJoin,PasswordPass"
  try {
    $sec = ConvertTo-SecureString $MachinePassword -AsPlainText -Force
    $cred = New-Object System.Management.Automation.PSCredential(($ComputerName + '$'), $sec)
    Add-Computer -DomainName $Domain -Options UnsecuredJoin,PasswordPass -Credential $cred -Force -ErrorAction Stop
    $joined = $true
    Note "joined (Add-Computer UnsecuredJoin,PasswordPass)"
  } catch { $addErr = $_.Exception.Message }
}
if (-not $joined) {
  $hint = switch ($wmiCode) {
    5    { "access denied: the pre-staged account may already have been used, or its password was changed. Regenerate the script in adctl." }
    53   { "network path not found: DNS/SMB to the DC failed." }
    1326 { "logon failure: the one-time password does not match the account. Regenerate the script in adctl." }
    1355 { "domain not found: DNS does not point at the DCs." }
    2691 { "already joined." }
    8557 { "the account was not found under this name and a new one could not be created: the computer name must equal the pre-staged name." }
    default { "" }
  }
  Fail ("domain join failed (WMI code " + $wmiCode + "; Add-Computer: " + $addErr + "). " + $hint + " Check " + $AdctlUrl + " -> Servers -> Windows machines -> " + $ComputerName + " and the troubleshooting help.")
}

# ---- 6. time service: domain hierarchy --------------------------------------
Step "Time: w32time follows the domain hierarchy (NT5DS)"
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters' -Name Type -Value 'NT5DS'
& w32tm /config /syncfromflags:DOMHIER /update | Out-Null
Restart-Service w32time -ErrorAction SilentlyContinue
& w32tm /resync /nowait 2>$null | Out-Null

# ---- 7. done -------------------------------------------------------------------
Cleanup-Secrets
Remove-Variable MachinePassword -ErrorAction SilentlyContinue
Write-Host ""
Write-Host ("JOINED " + $Domain + " as " + $ComputerName + ". The one-time password is now invalid.") -ForegroundColor Green
Write-Host "Next steps:"
Write-Host ("  1. Restart. Then log on as " + $NetBios + "\<user> (a domain user).")
Write-Host ("  2. Verify:  nltest /sc_verify:" + $Domain + "      gpupdate /force && gpresult /r")
Write-Host ("  3. adctl shows the machine as joined: " + $AdctlUrl + "/servers")
Write-Host "  4. Delete this script file: it contained the one-time password."
if ($NoReboot) { Write-Host "Restart the computer to finish."; exit 0 }
Write-Host "Restarting in 10 seconds (shutdown /a to cancel)..."
# shutdown.exe also works from non-interactive sessions, where Restart-Computer may not
& shutdown.exe /r /t 10 /f /c "adctl: finishing the domain join"
