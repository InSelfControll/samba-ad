# VM pilot — 2026-12-04: Windows join via adctl, backups out of the box

Same pilot as [vm-pilot-2026-12-03.md](vm-pilot-2026-12-03.md): realm
`ADPILOT.INTERNAL`, DCs `dc1` 10.0.11.3 (host adpilot-dc1 10.0.11.7, web admin
`https://10.0.11.7:8443`) and `dc2` 10.0.11.4 (host 10.0.11.8), image
`localhost/samba-ad-dc:4.22.11-deb13u1-r2`. Both DC hosts were upgraded to the
new `adctl` (re-run of `adctl install --answers-file`, DC2 with `--join`); the
summary on dc1 printed the new `WARNING BACKUPS ARE NOT CONFIGURED` because the
answers carry no backup key. Everything below was driven from the controller
through the web admin's HTML forms / JSON API as `pilotadmin`.

## 1. Windows: `adpilot-win10b` joined with the pre-staged join script — PASS

`adpilot-win10b` = a fresh `virsh vol-clone` of the user's original `win10.qcow2`
(100 GiB, 30 min 47 s; no original disk or VM was started or modified), defined
from `tests/vm-pilot/xml/adpilot-win10b.xml` (4 vCPU / 4 GiB, `vlan11`, VNC,
qemu-ga). Initial state: `DESKTOP-2VL81V7`, WORKGROUP, DNS 1.1.1.1/8.8.8.8,
Windows 10 Pro 10.0.19045. Driven headless through the qemu guest agent
(`tests/vm-pilot/winexec.py`, `winfile.py`; `WINVM=adpilot-win10b`) exactly as an
administrator would run the script (saved to Downloads, run in an elevated
PowerShell, `-NoReboot` so the output could be captured, restarts issued by
hand).

| Step | Evidence |
|---|---|
| *Servers → Add Windows machine* (HTML form): name `adpilot-win10b`, OU `OU=Windows,OU=Computers`, DNS via dc1+dc2 | `303 …/servers/windows/ADPILOT-WIN10B?token=…`; AD: `CN=ADPILOT-WIN10B,OU=Windows,OU=Computers,DC=adpilot,DC=internal`, status **pending**, expiry +24 h; audit `windows.create`, `windows.ou` ("delegation to svc-win-join already present") |
| Script download, once | `200`, `attachment; filename="join-ADPILOT-WIN10B.ps1"`, `$DnsServers = @('10.0.11.3', '10.0.11.4')`, one `$MachinePassword` line; second request `404`, audited `denied`; detail page shows "downloaded 1×" |
| Run 1 on the VM | DNS of `Ethernet Instance 0 2` set to the DCs (previous `1.1.1.1, 8.8.8.8` recorded in `C:\ProgramData\adctl\dns-before-14.json`); SRV `_ldap._tcp.dc._msdcs` → dc1/dc2; 8/8 TCP checks ok; **clock offset −32399 s → ABORT** (the clone's RTC was 9 h off; the preflight stopped before changing anything else). `w32tm /resync` against dc1 fixed it (offset −0.003 s) |
| Run 1b (same script, from Downloads) | rename `DESKTOP-2VL81V7 → ADPILOT-WIN10B`, saved copy with ACL `SYSTEM:F, Administrators:F` only, RunOnce `adctl-join` registered, exit 0 |
| Restart | `shutdown /r`; after boot `$env:COMPUTERNAME = ADPILOT-WIN10B` |
| Run 2 (the saved copy, as RunOnce would) | preflight ok (offset 0.61 s); **`joined (Win32_ComputerSystem.JoinDomainOrWorkgroup, unsecured join with the machine password)`** — i.e. `JOIN_DOMAIN\|JOIN_UNSECURE\|MACHINE_PASSWORD_PASSED` works against Samba 4.22 on the first try, the `Add-Computer` fallback was not needed; w32time set to NT5DS; saved copy and RunOnce removed; "JOINED adpilot.internal as ADPILOT-WIN10B" |
| adctl after the restart | `GET /api/v1/windows/ADPILOT-WIN10B`: **`status: joined`**, `operating_system: Windows 10 Pro 10.0 (19045)`, `dns_host_name: ADPILOT-WIN10B.adpilot.internal`, `dns_a: [10.0.11.28]` (secure dynamic update), `pending: null`; Servers page lists it with the Windows badge |
| On the machine | `PartOfDomain=True Domain=adpilot.internal`; `nltest /sc_verify:adpilot.internal` → `Trusted DC \\dc1.adpilot.internal … NERR_Success`; `w32tm /query /source` → `dc2.adpilot.internal`, `Type = NT5DS`; `gpupdate /force` + `gpresult /r /scope computer` → **Applied Group Policy Objects: Pilot-Test-Banner**, computer `CN=ADPILOT-WIN10B,OU=Windows,OU=Computers,…`, policy from dc2 |
| RDP as a domain user | RDP enabled + `ADPILOT\pilotuser` in Remote Desktop Users (guest agent). `xfreerdp /v:10.0.11.28 /u:pilotuser /d:ADPILOT /from-stdin /sec:nla` under `xvfb-run`: event 1149 *User authentication succeeded*, Security 4624; the GPO's logon banner ("ADPILOT Pilot") had to be acknowledged (Enter sent with XTest, `tests/vm-pilot/xkey.py`) — otherwise Windows logs the session off after ~2 min; then `quser` → **`pilotuser rdp-tcp#2 2 Active`**, profile `C:\Users\pilotuser`, LSM events 21/22 *Session logon succeeded / Shell start*; screenshot `tests/vm-pilot/shots/win10b-rdp-pilotuser.png` (the domain user's desktop) |
| *Remove from domain* (HTML form, confirm) | `303 /servers?ok=ADPILOT-WIN10B removed from the domain; dns A adpilot-win10b 10.0.11.28: deleted; computer account ADPILOT-WIN10B$ deleted`; `samba-tool computer list` no longer has it, `samba-tool dns query … adpilot-win10b A` → `WERR_DNS_ERROR_NAME_DOES_NOT_EXIST`; `GET /api/v1/windows/ADPILOT-WIN10B` → 404; audit `windows.remove`. The machine itself is untouched (still believes it is a member; its secure channel keeps working only until the DCs stop answering for the deleted account) |

Two script bugs were found by this run and fixed in the generator (golden
file updated): `Copy-Item` onto itself failed when the script was started
from its own saved path (the rename never happened), and `Restart-Computer`
did nothing from a non-interactive session (now `shutdown.exe /r /t 10`).
The one-time password never appeared in the audit log, job logs, journal or
`windows.json` (checked by `smoke.sh`); the script file was deleted from the
machine by the script itself after the join.

**adpilot-win10b is left running** (name `ADPILOT-WIN10B`, 10.0.11.28, no
longer a domain member on the DC side). The original `adpilot-win10` and
`win10` were not touched. Logs: `vm-pilot-win10b-join-run{1,2}.log`,
`vm-pilot-win10b-verify.log`, `vm-pilot-win10b-rdp.log`,
`vm-pilot-win10b-adctl-status.json`, `vm-pilot-win10b-audit.log`.

Not done: the optional WinRM remote mode (documented as not implemented).

## 2. Backups on dc1: generate key → local-only → off-host → decrypt → isolated restore — PASS

| Step | Evidence |
|---|---|
| Before | `GET /api/v1/backups`: `configured: false`, timer installed but disabled, warning *Backups are not configured*; DCs page shows **Set up backups**; `samba-dc-backup` would exit 78 |
| Generate key (passphrase from `tests/vm-pilot/secrets/backup_passphrase`, never on argv) | `201`, fingerprint `FFCB60C8…D2730882`, uid `adctl backup (ADPILOT.INTERNAL) <adctl-backup@adpilot.internal>`; private key downloaded **once** as `adctl-backup-key-adpilot.internal-D2730882.asc` (saved to `tests/vm-pilot/secrets/adctl-backup-key-adpilot.asc`, git-ignored); second download `404`; `/etc/samba-dc/gnupg` holds **no** secret key; `/dev/shm` clean; `backup.env` `GPG_RECIPIENT` set |
| Local-only settings (keep 7, daily 03:17, enabled) | `200`; `samba-dc-backup.timer` enabled+active, drop-in `samba-dc-backup.timer.d/adctl.conf` `OnCalendar=*-*-* 03:17:00`, next elapse shown; warning *Backups are not copied off-host (local only)* |
| Run backup | job succeeded in 59 s: `encrypted bundle samba-dc-dc1-20261204T020904Z.tar.gpg (1.7M)`, `WARNING: no OFFHOST_TARGET: the bundle stays on this host only`; `last-run.json` `status ok … offhost "local only …"`; page shows last run, newest bundle, checksum |
| Verify newest bundle | job: `sha256 OK`, `encrypted to key id 8649AD488585635D; configured recipient … has encryption key id(s): 8649AD488585635D`, `OK: bundle is intact and encrypted to the configured backup key` |
| Off-host target on the controller | user `adpilot-backup` (no password, `-M`), `/var/lib/adpilot-offhost/{.ssh,bundles}` 0700, `authorized_keys` = `command="/usr/local/bin/rrsync -wo /var/lib/adpilot-offhost/bundles",restrict <adctl's key>` (rrsync from the rsync support dir) — rsync-only, write-only into that directory |
| Test connection `adpilot-backup@10.0.11.14:/` | `ok: true`, host key pinned on first use (3 fingerprints shown), marker `.adctl-connection-test` appeared in `bundles/` |
| Settings with the target | `backup.env`: `OFFHOST_TARGET=adpilot-backup@10.0.11.14:/`, `OFFHOST_SSH_KEY=/var/lib/adctl/state/ssh/id_ed25519`, `OFFHOST_SSH_OPTS="-o UserKnownHostsFile=… -o StrictHostKeyChecking=yes …"`; no warnings left |
| Run backup | `copied off-host to adpilot-backup@10.0.11.14:/`; `samba-dc-dc1-20261204T021041Z.tar.gpg` + `.sha256` in `/var/lib/adpilot-offhost/bundles/` (owner adpilot-backup); `last-run.json` `offhost: copied to …` |
| Decrypt on the controller | `sha256sum -c` OK; private key imported into a temporary keyring with the passphrase; `gpg --decrypt \| tar -x` → `ad-backup.tar.bz2`, `deployment-info.txt` (host dc1, image digest, Samba 4.22.11), `config.tar` |
| Isolated restore check (`podman/dc-restore-test.sh` on the controller, `RESTORE_IMAGE` = the r2 image, `RESTORE_DOMAIN=adpilot.internal`) | `--internal` network 10.89.251.0/24, `samba-dc-provision restore` → `ready`; domain SID `S-1-5-21-917438721-3158133964-1904318632`; `samba-tool domain info` Forest/Domain `adpilot.internal`, DC `dcr.adpilot.internal`; all 7 FSMO roles on DCR; `adposix audit` ok; SRV `_ldap._tcp.adpilot.internal → dcr`; 13 users; `RESTORE-OK`; everything destroyed, temporary keyring removed (`vm-pilot-restore-test-20261204T021220Z.log`) |

The passphrase and the private key never left the controller except through
the one-time download; `smoke.sh` greps audit/job logs/journal/env file for
the passphrase. The timer stays enabled on dc1 (daily 03:17 UTC, off-host to
the controller).

## 3. Lab (controller) regression

- `cargo fmt --check`, `cargo clippy --all-targets -D warnings`, `cargo test`
  (core 31 incl. the join-script golden file, server 23 incl. gpg/backup env/
  windows store, adctl 30, gui 14): clean.
- `admin/tests/backup-script-test.sh`: 16/16 (no recipient → 78 + pointer;
  local-only; off-host dir; retention; failure path).
- `admin/tests/smoke.sh`: **234 passed, 0 failed** (new sections: Windows
  pre-stage/one-time script/kinit as the computer account with the script's
  password/regenerate/remove; backup key generate+download once+round trip,
  private key refused on import, own key import, settings validation, local
  only warning, test connection, backup + verify jobs, unconfigured → 400 /
  "Set up backups"); the final run after the last script fix (with the lab
  service on the final binary) was again 234 passed, 0 failed.
- `ui-shots.js`: 128 screenshots (new pages windows-new, windows, backups,
  help-windows, help-backups; phone + desktop, light + dark): no overflow, no
  console errors, no failed requests, all phone targets ≥ 44 px.
- `cargo test -p adctl-gui --test live -- --ignored`: passed (11 s).
