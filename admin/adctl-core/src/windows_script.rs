//! The PowerShell script a Windows administrator runs to join a pre-staged
//! computer account: pure text generation, so it can be golden-file tested.
//!
//! The one-time machine password is embedded in exactly one place
//! (`$MachinePassword = '…'`); everything else is validated input (NetBIOS
//! name, domain, OU, DC addresses). No domain-admin credential is ever part
//! of the script: the join authenticates as the computer account itself with
//! the pre-set password (`JOIN_UNSECURE | MACHINE_PASSWORD_PASSED`, the
//! supported "unsecured join" of a pre-created account), then Windows rotates
//! the machine password.

use chrono::{DateTime, Utc};

use crate::types::DcAddress;

#[derive(Debug, Clone)]
pub struct ScriptParams<'a> {
    /// NetBIOS computer name, upper case.
    pub name: &'a str,
    /// DNS domain, e.g. `ad.example.com`.
    pub domain: &'a str,
    /// NetBIOS domain name, e.g. `EXAMPLE`.
    pub netbios: &'a str,
    /// Full DN of the OU the account was created in.
    pub ou_dn: &'a str,
    pub dcs: &'a [DcAddress],
    /// DNS servers the script sets on the active adapter (DC IPs).
    pub dns_servers: &'a [String],
    pub password: &'a str,
    pub generated_by: &'a str,
    pub generated_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// Base URL of adctl, for the "next steps" text.
    pub adctl_url: &'a str,
}

/// PowerShell single-quoted literal (`'` doubled).
pub fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn ps_array(items: &[String]) -> String {
    if items.is_empty() {
        "@()".to_string()
    } else {
        format!(
            "@({})",
            items
                .iter()
                .map(|s| ps_quote(s))
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

/// File name of the download.
pub fn file_name(name: &str) -> String {
    format!("join-{}.ps1", name.to_ascii_uppercase())
}

/// The command to paste into an elevated PowerShell after saving the download.
pub fn one_liner(name: &str) -> String {
    format!(
        "Set-ExecutionPolicy -Scope Process Bypass -Force; & \"$env:USERPROFILE\\Downloads\\{}\"",
        file_name(name)
    )
}

/// Render the join script.
pub fn render(p: &ScriptParams<'_>) -> String {
    let dc_table = if p.dcs.is_empty() {
        "@()".to_string()
    } else {
        format!(
            "@(\n{}\n)",
            p.dcs
                .iter()
                .map(|d| {
                    format!(
                        "  @{{ Name = {}; Fqdn = {}; Ip = {} }}",
                        ps_quote(&d.name),
                        ps_quote(&d.fqdn),
                        ps_quote(&d.ip)
                    )
                })
                .collect::<Vec<_>>()
                .join(",\n")
        )
    };
    let header = format!(
        "# adctl domain join script for {name} ({domain})\n\
         # Generated {gen} UTC by {by}; the pre-staged account expires {exp} UTC.\n\
         #\n\
         # Run in an ELEVATED PowerShell on the Windows machine that should become\n\
         # {name}:   Set-ExecutionPolicy -Scope Process Bypass -Force; & .\\{file}\n\
         #\n\
         # What it does: points DNS at the domain controllers, checks DNS/ports/time,\n\
         # renames the computer if needed (reboot, then continues), joins the domain\n\
         # with the ONE-TIME machine password below (no admin credential involved),\n\
         # sets the time service to the domain hierarchy and asks for a reboot.\n\
         #\n\
         # This file contains a one-time secret. Delete it after the join.\n",
        name = p.name,
        domain = p.domain,
        gen = p.generated_at.format("%Y-%m-%d %H:%M:%S"),
        by = p.generated_by,
        exp = p.expires_at.format("%Y-%m-%d %H:%M:%S"),
        file = file_name(p.name),
    );
    let vars = format!(
        "$Domain = {domain}\n\
         $NetBios = {netbios}\n\
         $ComputerName = {name}\n\
         $AccountOU = {ou}\n\
         $DnsServers = {dns}\n\
         $Dcs = {dcs}\n\
         $MachinePassword = {pw}\n\
         $AdctlUrl = {url}\n",
        domain = ps_quote(p.domain),
        netbios = ps_quote(p.netbios),
        name = ps_quote(p.name),
        ou = ps_quote(p.ou_dn),
        dns = ps_array(p.dns_servers),
        dcs = dc_table,
        pw = ps_quote(p.password),
        url = ps_quote(p.adctl_url),
    );
    format!("{header}{PRELUDE}{vars}{BODY}")
}

const PRELUDE: &str = r#"#Requires -Version 5.1
[CmdletBinding()]
param(
  # Do not restart automatically (you restart yourself when asked).
  [switch]$NoReboot,
  # Leave the DNS client settings alone (DNS already points at the DCs).
  [switch]$SkipDns
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

"#;

const BODY: &str = r#"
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
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn params<'a>(dcs: &'a [DcAddress], dns: &'a [String]) -> ScriptParams<'a> {
        ScriptParams {
            name: "WS-FRONT-01",
            domain: "ad.example.com",
            netbios: "EXAMPLE",
            ou_dn: "OU=Windows,OU=Computers,DC=ad,DC=example,DC=com",
            dcs,
            dns_servers: dns,
            password: "GOLDEN-ONE-TIME-PASSWORD-0123456789abcdef",
            generated_by: "alice",
            generated_at: Utc.with_ymd_and_hms(2026, 12, 4, 10, 0, 0).unwrap(),
            expires_at: Utc.with_ymd_and_hms(2026, 12, 5, 10, 0, 0).unwrap(),
            adctl_url: "https://10.0.11.14:8443",
        }
    }

    fn fixture_dcs() -> Vec<DcAddress> {
        vec![
            DcAddress {
                name: "dc1".into(),
                fqdn: "dc1.ad.example.com".into(),
                ip: "192.0.2.10".into(),
            },
            DcAddress {
                name: "dc2".into(),
                fqdn: "dc2.ad.example.com".into(),
                ip: "192.0.2.11".into(),
            },
        ]
    }

    #[test]
    fn matches_golden_file() {
        let dcs = fixture_dcs();
        let dns = vec!["192.0.2.10".to_string(), "192.0.2.11".to_string()];
        let out = render(&params(&dcs, &dns));
        let golden = include_str!("../tests/fixtures/join-WS-FRONT-01.ps1");
        if out != golden {
            // print a unified hint; the fixture is regenerated by hand on
            // purpose so script changes are reviewed
            let first = out
                .lines()
                .zip(golden.lines())
                .position(|(a, b)| a != b)
                .unwrap_or(out.lines().count().min(golden.lines().count()));
            panic!(
                "join script differs from the golden file at line {} (rendered: {:?} / golden: {:?}); update tests/fixtures/join-WS-FRONT-01.ps1 if the change is intended",
                first + 1,
                out.lines().nth(first),
                golden.lines().nth(first)
            );
        }
    }

    #[test]
    fn password_appears_exactly_once_and_only_in_the_assignment() {
        let dcs = fixture_dcs();
        let dns = vec!["192.0.2.10".to_string()];
        let p = params(&dcs, &dns);
        let out = render(&p);
        assert_eq!(out.matches(p.password).count(), 1);
        assert!(out.contains(&format!("$MachinePassword = '{}'\n", p.password)));
        // the one-liner and the file name never carry the secret
        assert!(!one_liner(p.name).contains(p.password));
        assert_eq!(file_name("ws-front-01"), "join-WS-FRONT-01.ps1");
        assert!(one_liner("WS-FRONT-01").contains("join-WS-FRONT-01.ps1"));
    }

    #[test]
    fn quoting_and_flags() {
        assert_eq!(ps_quote("it's"), "'it''s'");
        let dcs = fixture_dcs();
        let out = render(&params(&dcs, &[]));
        assert!(out.contains("$DnsServers = @()\n"));
        assert!(out.contains("0x1 -bor 0x40 -bor 0x80"));
        assert!(out.contains("UnsecuredJoin,PasswordPass"));
        assert!(out.contains("-Name Type -Value 'NT5DS'"));
        assert!(out.contains("Rename-Computer -NewName $ComputerName -Force"));
        assert!(out.starts_with("# adctl domain join script for WS-FRONT-01 (ad.example.com)\n"));
        // CRLF-free: PowerShell is fine with LF, and the download sets the type
        assert!(!out.contains('\r'));
    }
}
