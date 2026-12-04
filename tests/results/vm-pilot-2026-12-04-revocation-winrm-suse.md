# VM pilot 2026-12-04 (evening): revocation bounds, DC failover, WinRM remote join, openSUSE client

Same pilot as before (`adpilot-dc1` 10.0.11.7 / DC 10.0.11.3, `adpilot-dc2`
10.0.11.8 / 10.0.11.4, `adpilot-rocky` 10.0.11.5, `adpilot-ubuntu` 10.0.11.6,
`adpilot-win10b` 10.0.11.28), plus a new `adpilot-suse` (openSUSE Leap 15.6
Minimal-VM cloud image, DHCP, 10.0.11.33). Both DCs were upgraded by re-running
`adctl install` with the new binary (`vm-pilot-adctl-upgrade-20261204b-dc{1,2}.log`):
dc1 `changed … pypsrp installed`, ansible tree updated, binary replaced,
service restarted; dc2 binary replaced, `dc-health ready`, `[ALL GOOD]`.

## 1. Revocation (open issue #1) — root causes and bounds

Investigated with SSSD `debug_level = 7` on both Linux pilot VMs (details and
settings: `docs/linux-clients.md#revocation`). Three causes, none of them the
entry cache:

1. `pac_lifetime` (300 s default): the first login after a change was served
   from the PAC stored at the user's previous login — no LDAP lookup at all.
2. `pam_initgroups_scheme = no_session` (SSSD ≥ 2.5.1 default): while the user
   has a session open, logins do not refresh groups online at all.
3. AD replication dc1 → dc2: 0.5–5.4 s in 80 membership changes
   (`vm-pilot-replication-lag-20261204.log`); clients bound to dc2 lag by that.

New settings derived from **one** variable `sssd_revocation_window` (300 s):
`entry_cache_timeout`/`memcache_timeout` 150, `pam_id_timeout` 5,
`pac_lifetime` 5, `pam_initgroups_scheme = always`. adctl additionally runs
`samba-tool drs replicate` to every other DC after a membership/disable change
and offers **Revoke now**.

Measured, new SSH session of `dave` after add/remove of a group, 10 trials per
direction per host (`revoke_measure.sh`; logs `vm-pilot-revocation-{before,after}-20261204.log`):

| Host | Before, idle | Before, user has a session open | After, idle | After, session open |
|---|---|---|---|---|
| adpilot-rocky (SSSD 2.9.9, SELinux enforcing) | 6–7 s (all 20) | **281–302 s** (3 remove, 3 add trials; stopped early, each trial ≈ cache window) | **0–1 s** (20) | **0–1 s** (20) |
| adpilot-ubuntu (SSSD 2.2.3, no `pam_initgroups_scheme`) | 6–7 s | 7–10 s | 0–1 s | 0–1 s |

Lab (window 60 s, Rocky 9 / Debian 13): 0.3–0.7 s in 88 trials idle and with
an open session (`lab-revocation-after-*.log`); before: 5–23 s idle with the
first login after the change always stale.

## 2. DC failover (C03)

`sssd_client` now writes `ad_server = <every DC>, _srv_`, `lookup_family_order
= ipv4_only`, DNS/LDAP/krb5 timeouts and `RES_OPTIONS=timeout:1 attempts:2` for
`sssd.service`. Lab, 10 iterations (20 logins) right after an SSSD restart with
one DC down: before 29.8–31.8 s on Rocky with DC1 down, after **4.9–5.2 s**,
0 failures either way (`failover-{before,after}-20261204.log`). Pilot
(`failover_pilot.sh`, `samba-dc` stopped on dc1, SSSD restarted, immediate
login): **6 of 6 logins OK**, Rocky 4.7–5.0 s, Ubuntu 0.2–6.7 s.

## 3. WinRM remote join — PASS on adpilot-win10b

`adpilot-win10b` was unjoined (`UnjoinDomainOrWorkgroup`), renamed to
`W10B-FRESH` and rebooted, so the rename → restart → join path is exercised.
WinRM enabled as a customer admin would (`win-enable-winrm.ps1` via the guest
agent: `Enable-PSRemoting`, `LocalAccountTokenFilterPolicy=1`, self-signed
HTTPS listener on 5986, firewall rule). Then through the pilot web API as
`pilotadmin`:

| Step | Result |
|---|---|
| `POST /windows` ADPILOT-W10B | 201, pending |
| `POST /windows/ADPILOT-W10B/winrm/probe` 10.0.11.28 | fingerprint `BD:A9:18:B1:…:7C:59`, subject `CN=W10B-FRESH`, pin `new`; equals `Get-FileHash` of the listener certificate on the machine |
| direct helper test with a wrong pin | `SSLError: Fingerprints did not match` — nothing sent |
| `POST …/winrm/join` (local admin `code`, password in the request body only) | 202; job `20261204T185136Z-22b4a3` **succeeded**: connected (pinned), script placed (Administrators+SYSTEM ACL), pass 1 renamed → restart awaited (boot time changed) → pass 2 preflight ok, `JoinDomainOrWorkgroup` joined, restart awaited, `nltest /sc_verify` `NERR_Success`, script copy removed |
| `GET /windows/ADPILOT-W10B` | `joined`, `ADPILOT-W10B.adpilot.internal`, Windows 10 Pro, A 10.0.11.28 |
| `gpupdate /force; gpresult /scope computer /r` (over WinRM) | *completed successfully*; **Applied: Pilot-Test-Banner, Default Domain Policy** from dc2 |
| `nltest /dsgetdc` | dc2.adpilot.internal |
| secrets | password absent from the job log, audit (`windows.winrm_join … over https://10.0.11.28:5986 as code`) and `winrm_pins.json` (holds only the fingerprint) |
| RDP login as a domain user | **not re-done this round** (verified on 2026-12-03 for the same clone image via xfreerdp); the machine is left joined |

HTTP-5985 mode and Kerberos authentication were not exercised on the pilot
(NTLM over HTTPS was). `pypsrp` 0.9.1 / `pyspnego` 0.13.

## 4. openSUSE Leap 15.6 client — PASS after 4 role fixes

Onboarded through the pilot web app's SSH flow (key auth as root, inventory
group `production`): OS detected `openSUSE Leap 15.6 (family Suse, zypper)`,
`python3 missing` → bootstrap installed `python311` (Leap's `python3` is 3.6,
too old for Ansible; the probe now looks for ≥ 3.8), preflight green after the
VM's DNS was pointed at the DCs (as the other pilot clients were at creation).

Join job: `ok=55 changed=18 failed=0` (`vm-pilot-onboard-suse.log`). Checks:

| Check | Result |
|---|---|
| `adcli testjoin` | validated |
| uid/gid alice / dave | `200001/200000`, `200004/200000` — equal to adpilot-rocky and AD |
| SSH login alice (login-production), dave (login-all) | OK |
| erin (no login group) | denied (`pam_sss(sshd:account): Access denied … 6`) |
| frank disabled on the DC | denied; no text (pam_echo step not implemented for `pam-config`, as documented) |
| sudo: alice `ALL`, bob only the two `systemctl app.service` commands, carol none | correct **after fix 3** |
| `/srv/app` ACLs (`getfacl`): group + default entries writers rwx / readers r-x | present; bob writes, carol reads, carol cannot write |
| home directories | `/home/alice` created; **0755** on run 1 → fix 2 (`--mkhomedir-umask=0077`) |
| AppArmor | module loaded, 58 profiles enforcing, **0 `DENIED`** in the kernel log |
| PAM via `pam-config`, NSS `files sss` | yes |
| second run | `changed=4` (sudoers fix applied, `/etc/sssd` mode flip + restart) → fix 4; third run `changed=3` (group of `/etc/sssd` flipped root↔sssd by the unit) → fix 5 (`sssd_conf_group`); **fourth run `ok=53 changed=0`** (`vm-pilot-onboard-suse-run4.log`) |

Fixes: (1) `local_breakglass` accepted only `files` in `nsswitch.conf`,
SUSE's default is `compat`; (2) `pam-config --mkhomedir` without a umask left
homes 0755; (3) openSUSE's `/etc/sudoers` has `Defaults targetpw` + `ALL
ALL=(ALL) ALL` — sudo asked for root's password and every user had a rule;
`access_policy` now comments both out on the SUSE family
(`docs/linux-clients.md#sudo-on-suse`); (4) the SUSE unit does `chmod g+x
/etc/sssd`, so the directory must be 0750 (was flipped to 0740 each run).

## 5. Lab

`admin/tests/smoke.sh`: **461 passed, 0 failed** (`smoke-20261204-revoke-winrm.log`),
incl. ~90 new checks (revoke now with an unreachable host, mail contacts,
per-host computer OU with move, `R&D (Lab #2)` Windows OU, WinRM probe/pin/join
against adctl's own TLS port, secrets absent from logs).
`cargo test -p adctl-gui --test live -- --ignored`: passed.
