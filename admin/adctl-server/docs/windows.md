# Add a Windows machine

Windows machines are not Ansible targets: there is no SSH, they are
administered over RDP and governed by Group Policy. adctl joins them with a
**pre-staged computer account and a one-time machine password**, so no domain
administrator credential ever reaches the machine or the person running the
join.

## How the join works

1. **Pre-stage.** *Servers → Add Windows machine*: computer name (NetBIOS
   rules: 1–15 letters, digits or dashes, not all digits), the OU (default
   `OU=Windows,OU=Computers`, created if missing with the same join-delegation
   pattern as the Linux OU), an optional description and which DCs the
   machine should use as DNS servers. adctl creates the computer account on
   the PDC emulator and sets a random one-time machine password (through a
   SamDB call on stdin, never on a command line). The account is valid for 24
   hours; if nothing joins by then it is deleted automatically.
2. **Download the script, once.** The detail page offers `join-<NAME>.ps1`
   exactly once. It is the only place the one-time password appears, the
   download is audited (`windows.script_download`), and the password is
   dropped from server memory as soon as it was served. Lost it? **Regenerate
   script** sets a new password and issues a new download.
3. **Run it on the machine** in an elevated PowerShell (the copy button gives
   the command). The script:
   - requires elevation;
   - sets the DNS client servers of the adapter with the default route to the
     DC IPs and records the previous values in `%ProgramData%\adctl`;
   - preflight: `_ldap._tcp.dc._msdcs.<domain>` SRV lookup, TCP 88/389/445/464
     to every DC, clock offset under 5 minutes (`w32tm /stripchart`); any
     failure aborts with a clear message before anything is changed;
   - renames the computer first if its name differs — restart; after you log
     on again as a local administrator the join continues (RunOnce), or run
     the saved copy `%ProgramData%\adctl\join-<NAME>.ps1`;
   - joins with `Win32_ComputerSystem.JoinDomainOrWorkgroup` and the flags
     `JOIN_DOMAIN | JOIN_UNSECURE | MACHINE_PASSWORD_PASSED` (the supported
     "unsecured join" of a pre-created account; `Add-Computer -Options
     UnsecuredJoin,PasswordPass` is the fallback). Windows authenticates as the
     computer account with the one-time password and immediately rotates it;
   - sets the Windows Time service to the domain hierarchy (`NT5DS`);
   - prints the next steps and restarts.
4. **Joined.** adctl polls the computer object: once `pwdLastSet` differs from
   the pre-staged value, or `dNSHostName`/`operatingSystem` are set, the
   machine shows **joined** with its OS version; the DNS A record is shown
   when Windows has registered it (secure dynamic update after the first
   logon).

Verify on the machine: `nltest /sc_verify:<domain>`, `gpupdate /force` then
`gpresult /r`, `w32tm /query /source` (a DC). Log on as `DOMAIN\user` over
RDP.

## Remove from domain

The detail page's **Remove from domain** deletes the computer account and its
DNS A record on the DC (after confirmation). The machine itself is not
touched: it keeps thinking it is a member until someone runs
`Remove-Computer` / joins a workgroup locally. Pending accounts have **Cancel
pre-staging** instead.

## Windows and the Linux policy

The access policy (login groups, sudo, directories) is Linux-only: SSSD
enforces it, Windows never sees it. Windows gets its policy from GPOs linked
to the OU the account lives in — which is why the OU is a form field. The
**Group permissions** page shows Linux rights only; a group with no Linux
grants may still matter on Windows through Group Policy.

Windows machines are not written to the Ansible inventory, so no playbook can
ever target them.

## Remote mode (WinRM)

Optional. Instead of carrying the script to the machine, adctl can run it
there over WinRM. You need a local administrator account of the machine and
WinRM enabled on it; everything else is the same join.

**Once, on the machine** (elevated PowerShell):

```
Enable-PSRemoting -Force -SkipNetworkProfileCheck
# local administrators other than the built-in "Administrator" need this
# to be administrators over the network:
New-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System -Name LocalAccountTokenFilterPolicy -Value 1 -PropertyType DWord -Force
# HTTPS listener with a self-signed certificate
$cert = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME -CertStoreLocation Cert:\LocalMachine\My
New-Item WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $cert.Thumbprint -Force
New-NetFirewallRule -DisplayName 'WinRM HTTPS (adctl)' -Direction Inbound -Protocol TCP -LocalPort 5986 -Action Allow
```

**In adctl**, on the page of the pre-staged machine (*Optional · Let adctl run
the join over WinRM*):

1. **Check the machine**: give its address. adctl looks at the listener and
   shows the **SHA-256 fingerprint of its certificate**. No credential has
   been sent yet.
2. **Compare the fingerprint on the machine.** The page shows a PowerShell
   command that prints it there. This is the same idea as an SSH host key: a
   self-signed certificate proves nothing by itself, the comparison does.
   adctl remembers the confirmed certificate per address and warns loudly if
   a different one answers later.
3. Enter the **local administrator** and its password, tick the confirmation
   and **Join over WinRM**. The password is used for this one job; it is not
   stored, not logged and not part of any command line.
4. The job shows the script's output as it runs. If the computer name
   differs, the machine is renamed and restarted, then joined, then restarted
   again; adctl waits for each restart (up to 10 minutes) and finally
   verifies the membership (`nltest /sc_verify`). The Servers page then shows
   **joined**.

What is protected and what is not:

| Connection | Password and script on the wire | Is it really that machine? |
|---|---|---|
| **HTTPS 5986** (default) | TLS | yes, if you compared the fingerprint; every connection of the job must present exactly that certificate |
| **HTTP 5985** | encrypted by NTLM or Kerberos message encryption | **not verified**; adctl says so and asks you to accept it |

Basic authentication is never used, on either port. adctl authenticates with
NTLM (or Kerberos where available).

The copy of the script that the job writes to the machine
(`C:\ProgramData\adctl\join-<NAME>.ps1`, readable by Administrators and
SYSTEM only) is deleted when the join is done or has failed. After the join
you may disable WinRM again (`Disable-PSRemoting`, remove the listener and the
firewall rule); adctl does not need it afterwards.

Requires the Python module `pypsrp` in adctl's environment; `adctl install`
adds it. If it is missing the job says so.

API:

```
POST /api/v1/windows {"name":"WS-01","ou":null,"description":"","dns_dcs":[]}
  → 201 {machine, script_url, one_liner}       (script_url works once)
GET  /api/v1/windows/{name}/script/{token}      → join-WS-01.ps1 (text/plain)
GET  /api/v1/windows | /windows/{name}
POST /api/v1/windows/{name}/regenerate | /cancel      DELETE /api/v1/windows/{name}
POST /api/v1/windows/{name}/winrm/probe {"address":"10.0.0.50","https":true}
  → {fingerprint, fingerprint_display, subject, not_after, pin, verify_command}
POST /api/v1/windows/{name}/winrm/join
     {"address","https":true,"fingerprint","username","password"}  → 202 {job}
```

## Troubleshooting

**Remote mode: `WinRM connection or logon failed`** — wrong user or
password, the account is not an administrator over the network (see
`LocalAccountTokenFilterPolicy` above), or the WinRM service is not running.
`the WinRM certificate changed` means a different certificate answered than
the one you confirmed: check the machine before trying again.

**Remote mode: the script says `already a member`** — the machine still
belongs to a domain (possibly one whose computer account was deleted). Leave
it on the machine first (`Remove-Computer -WorkgroupName WORKGROUP`, restart),
then join.

**Preflight: cannot resolve `_ldap._tcp.dc._msdcs.<domain>`** — the DNS
servers set by the script are not the DCs, or UDP/TCP 53 to them is blocked.
`Resolve-DnsName -Server <dc ip> -Type SRV _ldap._tcp.dc._msdcs.<domain>` from
the machine must answer. Re-run the script (it is idempotent); use `-SkipDns`
only if DNS is already correct.

**Preflight: unreachable `<dc> <ip>:<port>`** — firewall or VLAN between the
machine and the DC. Every DC needs TCP 88, 389, 445 and 464 (and 135/49152+
for RPC, 53 for DNS, UDP 123 for time); see the network documentation.

**Preflight: clock offset exceeds 5 minutes** — Kerberos refuses. Set the
clock or `w32tm /resync` against a reachable time source, then re-run.

**Join: WMI code 1326 (logon failure)** — the one-time password does not match
the account: the script was downloaded before a *Regenerate*, or the account
was re-created. Regenerate the script in adctl and run the new one.

**Join: WMI code 5 (access denied)** — the account has already been used (its
password was rotated) or is disabled. Check the detail page: if it says
*joined*, the machine may be joined already (`nltest /sc_verify`). Otherwise
regenerate.

**Join: WMI code 8557 / "could not be created"** — Windows tried to create a
*new* account because the computer name does not equal the pre-staged name.
Let the script rename the machine (do not skip the rename step), or pre-stage
the account under the machine's current name.

**Join: 1355 (domain not found) / 53** — DNS again: the machine must resolve
the domain through a DC.

**Joined but no DNS A record** — Windows registers its address with a secure
dynamic update after the first logon of a domain user or `ipconfig
/registerdns`. If it never appears, the DC's `allow dns updates` setting or a
stale record owned by an old account is the cause (see *DNS REFUSED after
re-creating a computer* in Troubleshooting).

**The account disappeared** — a pre-staged account that is not used within 24
hours is deleted (audit action `windows.expire`). Pre-stage it again.

**RDP logon of a domain user hangs or is logged off after two minutes** — a
GPO with *Interactive logon: Message* (a logon banner) must be acknowledged
with a click or Enter before the session starts; an unattended RDP client
that never sends it is logged off. That is Windows behaviour, not a join
problem: `nltest /sc_verify` passes and the Security log shows the logon.

**The script printed JOINED but the machine did not restart** — the final
restart uses `shutdown.exe /r /t 10`; `shutdown /a` cancels it. From an
elevated interactive PowerShell it always runs; restart by hand otherwise.

**RunOnce did not continue after the rename** — log on as a local
administrator and run `%ProgramData%\adctl\join-<NAME>.ps1` in an elevated
PowerShell; the saved copy is readable by Administrators and SYSTEM only and
is deleted after a successful join.
