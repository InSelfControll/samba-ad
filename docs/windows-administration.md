# Windows administration

> Executed on the VM pilot: join, GPO and RDP in
> `tests/results/vm-pilot-2026-12-03.md` (manual `Add-Computer`) and
> `tests/results/vm-pilot-2026-12-04-windows-backups.md` (adctl's pre-staged
> join script). The container lab has no Windows host.

## Prerequisites

- Windows 10/11 Pro/Enterprise or Server 2019+, on a VLAN allowed to reach the
  DCs ([network-and-firewall.md](network-and-firewall.md)).
- DNS: OPNsense with the conditional forwarders, or the DC IPs directly.
  Check: `nslookup -type=SRV _ldap._tcp.dc._msdcs.ad.example.com`.
- Time within 5 minutes of the DCs (`w32tm /stripchart /computer:dc1.ad.example.com /samples:3`).

## Domain join

**Preferred: adctl.** *Servers → Add Windows machine* pre-stages the computer
account (`OU=Windows,OU=Computers` by default) with a one-time machine
password and gives you `join-<NAME>.ps1` to run once in an elevated
PowerShell on the machine: it sets DNS to the DCs, runs the preflight
(SRV, ports, time), renames if needed, joins with the unsecured-join
mechanism (`JOIN_UNSECURE | MACHINE_PASSWORD_PASSED`, i.e. the machine
authenticates as its own pre-created account; no admin credential leaves
adctl), sets `w32time` to `NT5DS` and restarts. adctl then shows *joined*
with the OS version, and *Remove from domain* deletes account + DNS record.
Details and troubleshooting: the in-app help page *Add a Windows machine*
(`docs/admin-app.md#windows-machines`).

**Manual alternative.**

1. `Settings → System → About → Domain or workgroup` (or `sysdm.cpl` →
   *Change*) → Domain `ad.example.com`. Use a delegated join account for
   workstations (same delegation pattern as `svc-linux-join`, on
   `OU=Windows,OU=Computers`), not Administrator.
2. Reboot. Log in as `EXAMPLE\alice`.
3. Evidence: `whoami /fqdn`, `nltest /dsgetdc:ad.example.com`, `klist`,
   `w32tm /query /source` (should be a DC), and the DNS record registered
   (`nslookup <pc>.ad.example.com`).

## RSAT

Install: `Settings → Optional features → RSAT: Active Directory Domain
Services and Lightweight Directory Services Tools`, `RSAT: Group Policy
Management Tools`, `RSAT: DNS Server Tools`.
Run as a domain admin account (separate from daily accounts).

- **Users/groups:** *Active Directory Users and Computers*. Create users in
  `OU=Users,OU=Linux` (or your OU). Create **global security** groups for
  Linux access (`linux-*`).
- **POSIX attributes (supported tool):** *View → Advanced Features* → object
  → **Attribute Editor** → `uidNumber`, `gidNumber`, `unixHomeDirectory`,
  `loginShell` (users) / `gidNumber` (groups). The old "UNIX Attributes" tab
  (IDMU) is gone since Server 2016 RSAT. Use Attribute Editor or PowerShell:
  ```powershell
  Set-ADUser alice -Replace @{uidNumber=200000; gidNumber=200000; unixHomeDirectory='/home/alice'; loginShell='/bin/bash'}
  ```
  Preferred: `adposix user ensure` on the PDC emulator, which allocates IDs
  safely. After any manual edit, run `adposix audit`.
- **DNS:** *DNS Manager* → connect to `dc1.ad.example.com`.

## Basic GPO validation

1. On the admin workstation: GPMC → `ad.example.com` → create GPO
   `Pilot-Test-Banner` linked to the pilot workstation OU, e.g. *Computer
   Configuration → Policies → Windows Settings → Security Settings → Local
   Policies → Security Options → Interactive logon: Message text*.
2. GPMC targets the **PDC emulator** (dc1). Run `samba-dc-sysvol-sync` (or wait
   for the timer) so DC2 has the files.
3. On the client: `gpupdate /force`, then `gpresult /r` (the GPO is listed as
   applied), and check the logon banner after reboot.
4. Stop DC1 and repeat `gpupdate /force`. It must succeed from DC2, which
   proves SYSVOL sync.

## GPO links per OU in adctl

*Organization* in adctl shows, for every OU and the domain root, the GPOs
linked there and lets an admin link an existing GPO, unlink it, enforce it or
disable the link. That changes only the `gPLink` attribute (no SYSVOL change,
no sync needed). Creating and editing GPOs stays in GPMC as described above.
Computers are moved between OUs on the same page (or from the Windows table on
*Servers*); the domain membership is unaffected. Verified on the pilot
(`tests/results/vm-pilot-2026-12-04-ou-teams.md`).

## Separation from Linux policy

- Windows policy = GPOs. Linux policy = Ansible `access_policy`. SSSD on Linux
  does **not** evaluate GPOs (`access_provider = simple`,
  `ad_gpo_access_control = disabled`).
- Don't link "logon rights" GPOs with the intent of controlling Linux hosts.
- Domain Admins get no Linux root ([authorization-model.md](authorization-model.md)).
