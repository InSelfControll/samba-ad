# VM pilot — 2026-12-04: OUs, object moves, GPO links, login_messages fix

Same pilot as [vm-pilot-2026-12-04-windows-backups.md](vm-pilot-2026-12-04-windows-backups.md)
(realm `ADPILOT.INTERNAL`, web admin `https://10.0.11.7:8443`, driven as
`pilotadmin` through the HTML forms and the JSON API). Raw logs:
`vm-pilot-adctl-ou-dc1-run{1,2}.log`, `vm-pilot-adctl-ou-dc2.log`,
`vm-pilot-ou-prodapps.log`, `vm-pilot-ou-gpo-link.log`.

## 1. Upgrade by re-running the installer — PASS (one installer bug fixed)

`adctl install --answers-file … --password-stdin` re-run on dc1 and
(`--join`) on dc2 with the new binary. First attempt on dc1: the binary was
replaced but **`adctl.service` kept running the old one** (`/organization`
→ 404). Fixed in `adctl/src/webapp.rs`: the service is restarted when the
installed binary changed or the running process executes a deleted file.
Second attempt: `changed /usr/local/sbin/adctl`, `changed adctl.service
restarted`, `/organization` → 200. dc2: `dc-health ready`, replication
`[ALL GOOD]`.

## 2. `login_messages.yml: No such file or directory` — fixed, verified

| Step | Result |
|---|---|
| stopgap copy moved away (`group_vars/all/` then holds only `access_policy.yml`, `domain.yml`, `vault.yml`) | — |
| `GET /policy` | `200`; card *Login messages* with the badge **role defaults**, the three default texts and the note that the inventory has no file |
| `GET /api/v1/policy` | `login_messages_defaults: true`, `login_messages_problem: null`, `login_messages` = the role defaults |
| every other page (dashboard, users, groups, teams, organization, permissions, servers, dcs, backups, jobs, audit, help) | `200` |
| installer re-run | `changed …/group_vars/all/login_messages.yml (from the example inventory)`; second line for the binary: `ok` (no restart needed) |
| `GET /api/v1/policy` | `login_messages_defaults: false`, path of the new file |

## 3. "Can I create an OU for Linux servers? Example: ProdApps" — PASS

| Step | Evidence |
|---|---|
| *Organization → New OU*: `ProdApps`, parent `Computers / Linux`, *Linux servers* ticked | `303 …ok=OU created: OU=ProdApps,OU=Linux,OU=Computers; join delegation to svc-linux-join set on …` |
| move the **already joined** `ADPILOT-ROCKY` into it (bulk-move form on the OU) | DN `CN=ADPILOT-ROCKY,OU=Linux,OU=Computers,…` → `CN=ADPILOT-ROCKY,OU=ProdApps,OU=Linux,OU=Computers,…` |
| on adpilot-rocky (SELinux enforcing), after `sss_cache -E` + `systemctl restart sssd` | `adcli testjoin`: *Successfully validated join*; `kinit -k ADPILOT-ROCKY$` ok; `id alice` unchanged (`uid=200001`, production groups); SSH password login as `alice` → `LOGIN-OK alice@adpilot-rocky`; adctl Servers: `joined` |
| second placement: *New OU* `Servers` at the domain root with **nothing ticked**; `adpilot-ubuntu` removed from the domain (inventory entry, computer account, keytab) and re-added with *Add machine over SSH*, *OU for the computer account* = `Servers`, *…or create a new OU inside it* = `ProdApps` | onboarding log: `OU created: OU=ProdApps,OU=Servers`, `join delegation to svc-linux-join set on OU=ProdApps,OU=Servers`, `computer account will be created in OU=ProdApps,OU=Servers`; preflight 3/3; join job `succeeded` (`failed=0`) |
| result | AD: `CN=ADPILOT-UBUNTU,OU=ProdApps,OU=Servers,DC=adpilot,DC=internal`; `hosts.yml`: `ad_computer_ou: OU=ProdApps,OU=Servers` under the host, written and committed by adctl (`inventory: adpilot-ubuntu added via adctl by pilotadmin`, tree clean); `adcli testjoin` ok; `id alice` ok; SSH password login as `alice` → `LOGIN-OK alice@adpilot-ubuntu` |
| tree | `OU=ProdApps,OU=Linux,OU=Computers`: 1 computer, delegation `svc-linux-join`; `OU=ProdApps,OU=Servers`: 1 computer, delegation `svc-linux-join`; `OU=Servers`: no delegation |

**Left in place** as the answer to the question: both `ProdApps` OUs with one
pilot server each, and `OU=Servers`. To undo: move the two computers back to
`Computers / Linux` on the Organization page and delete the three empty OUs.

## 4. GPO link through a new OU, Windows computer moved — PASS

Machine: `adpilot-win10` (computer account `ADPILOT-WIN10$`, CN
`DESKTOP-2VL81V7`), driven through the qemu guest agent
(`tests/vm-pilot/winexec.py`). `Pilot-Test-Banner` is linked to
`OU=Windows,OU=Computers`; the test OU is created *outside* that subtree so
the GPO can only arrive through the new link.

| Step | `gpresult /r /scope computer` after `gpupdate /force` |
|---|---|
| *New OU* `Kiosks` under `OU=Computers` (Windows joins ticked → delegation to `svc-win-join`); *Servers → Windows table*: move `ADPILOT-WIN10` there | computer `CN=DESKTOP-2VL81V7,OU=Kiosks,OU=Computers,…`; applied GPOs: none; `nltest /sc_verify` → `NERR_Success` (dc1) |
| *Organization → Kiosks → Link GPO* `Pilot-Test-Banner` | `gPLink: [LDAP://CN={6F50097C-…},CN=Policies,CN=System,DC=adpilot,DC=internal;0]`; applied GPOs: **Pilot-Test-Banner** |
| *Enforce*, then *Unlink* | applied GPOs: none again |
| move back to `OU=Windows,OU=Computers` | computer `…,OU=Windows,OU=Computers,…`; applied GPOs: **Pilot-Test-Banner** (its original link); `nltest /sc_verify` → `NERR_Success` |
| delete the empty `OU=Kiosks` | `OU deleted` |

SYSVOL checksum (sha256 over every file) identical before and after the link
changes: only `gPLink` was written. Audit: `ou.create`, `object.move`,
`gpo.link` (×3), `gpo.unlink` (×2), `ou.delete`.

Observation (now in the help page): the first pass ran `gpupdate` within a
second of each change and the client, served by dc2, saw the *previous*
state each time (replication dc1 → dc2 had not happened yet). The table is
the second pass, which waited until dc2 had the attribute.

## Pilot state afterwards

DCs healthy, replication `[ALL GOOD]`, both Linux clients and
`adpilot-win10` joined and working, `login_messages.yml` present,
`adctl.service` on the new binary. `adpilot-win10b` was not needed and not
touched; no original VM was touched.
